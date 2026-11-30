package access

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/agentic"
	"github.com/openidx/openidx/internal/mcpserver"
	"github.com/openidx/openidx/internal/revocation"
)

// The person's own map, access and devices as MCP resources (7c), and the
// cards a client prepared, so that a client can listen for a change: a
// request decided, an access ending, a card confirmed. Every read is the
// person's own, at the organization's redaction level, and stops with the
// assistant. A listen re-reads its resources every mcpPollEvery and ends
// after mcpListenFor, at the token's expiry, or as soon as the token is
// revoked, the client is no longer allowed or the assistant is stopped.

var (
	mcpPollEvery = 15 * time.Second
	mcpListenFor = 10 * time.Minute
)

// maxListensPerUser bounds the open listens of one person, across clients.
const maxListensPerUser = 2

const (
	resMap          = "openidx://my/map"
	resEntitlements = "openidx://my/entitlements"
	resDevices      = "openidx://my/devices"
	resCardPrefix   = "openidx://my/cards/"
)

func mcpResources() []mcpserver.Resource {
	return []mcpserver.Resource{
		{URI: resMap, Name: "my-map", Title: "My places", MimeType: "application/json",
			Description: "Every place the person may open: id, name, kind, folder and status (ready, request_access, unavailable)."},
		{URI: resEntitlements, Name: "my-access", Title: "My access", MimeType: "application/json",
			Description: "What the person holds and until when, and their access requests with status. Listen to it to hear when a request is decided."},
		{URI: resDevices, Name: "my-devices", Title: "My devices", MimeType: "application/json",
			Description: "The person's enrolled devices and their state."},
	}
}

func mcpTemplates() []mcpserver.ResourceTemplate {
	return []mcpserver.ResourceTemplate{{URITemplate: resCardPrefix + "{id}", Name: "card", Title: "A prepared card",
		MimeType:    "application/json",
		Description: "A card this client prepared: offered, used (the person confirmed it), declined or expired. Listen to it to hear when the person confirms."}}
}

// mcpListenLimiter counts open listens per person. The zero value is ready.
type mcpListenLimiter struct {
	mu   sync.Mutex
	open map[string]int
}

// begin admits one more listen for the person, or refuses it.
func (l *mcpListenLimiter) begin(userID string) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open == nil {
		l.open = map[string]int{}
	}
	if l.open[userID] >= maxListensPerUser {
		return nil, false
	}
	l.open[userID]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.open[userID]--; l.open[userID] <= 0 {
				delete(l.open, userID)
			}
		})
	}, true
}

// mcpResourceEnv is what a read needs from the authenticated request.
type mcpResourceEnv struct {
	turn     *assistTurnState
	p        agentic.Principal
	clientID string
	level    agentic.Redaction
	off      bool
}

// readResource reads one resource for the person, masked; found is false for
// a URI they have nothing at, and for everything while the assistant is off.
func (s *Service) readResource(ctx context.Context, env mcpResourceEnv, uri string) (string, bool) {
	if env.off {
		return "", false
	}
	c := env.turn.request(ctx)
	var v any
	var err error
	switch {
	case uri == resMap:
		v, err = s.mapResource(c, env.p.OrgID, env.p.UserID)
	case uri == resEntitlements:
		v, err = s.myEntitlements(c, env.p.OrgID, env.p.UserID)
	case uri == resDevices:
		v, err = s.devicesResource(ctx, env.p)
	case strings.HasPrefix(uri, resCardPrefix):
		var found bool
		v, found, err = s.cardResource(c, env, strings.TrimPrefix(uri, resCardPrefix))
		if err == nil && !found {
			return "", false
		}
	default:
		return "", false
	}
	if err != nil {
		s.logger.Warn("mcp: cannot read a resource", zap.String("uri", uri), zap.Error(err))
		return "", false
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return agentic.Mask(string(raw), env.level), true
}

// mapResource is the person's map, without the words it is matched on.
func (s *Service) mapResource(c *gin.Context, orgID, userID string) (any, error) {
	m, err := s.assistMap(c, orgID, userID)
	if err != nil {
		return nil, err
	}
	type place struct {
		ID     string   `json:"id"`
		Name   string   `json:"name"`
		Kind   string   `json:"kind"`
		Group  []string `json:"group"`
		Status string   `json:"status"`
	}
	places := make([]place, 0, len(m.Nodes))
	for _, n := range m.Nodes {
		g := n.Group
		if g == nil {
			g = []string{}
		}
		places = append(places, place{ID: n.ID, Name: n.Name, Kind: string(n.Kind), Group: g, Status: n.Status})
	}
	return map[string]any{"places": places}, nil
}

// devicesResource is the person's devices without the time of their last
// report, which changes with every heartbeat: a listener is told when a
// device's state changes, not each time it checks in.
func (s *Service) devicesResource(ctx context.Context, p agentic.Principal) (any, error) {
	devices, err := s.collectUserDevices(ctx, p.OrgID, p.UserID)
	if err != nil {
		return nil, err
	}
	type device struct {
		AgentID   string `json:"agent_id"`
		Platform  string `json:"platform,omitempty"`
		Status    string `json:"status"`
		Reporting *bool  `json:"reporting_now,omitempty"`
	}
	out := []device{}
	for _, d := range devices {
		if z := d.Ziti; z != nil {
			out = append(out, device{z.AgentID, z.Platform, z.Status, z.Live})
		}
	}
	return map[string]any{"devices": out}, nil
}

// cardResource is a card this client prepared for this person.
func (s *Service) cardResource(c *gin.Context, env mcpResourceEnv, id string) (any, bool, error) {
	if _, err := uuid.Parse(id); err != nil {
		return nil, false, nil
	}
	var kind, status, name string
	var expired bool
	err := s.db.Pool.QueryRow(c.Request.Context(), `
		SELECT kind, status, expires_at <= NOW(), COALESCE(payload->'card'->>'name', '')
		  FROM agentic_intents
		 WHERE id = $1 AND org_id = $2 AND user_id = $3 AND acting_client = $4`,
		id, env.p.OrgID, env.p.UserID, env.clientID).Scan(&kind, &status, &expired, &name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if status == "offered" && expired {
		status = "expired"
	}
	return map[string]any{"id": id, "kind": kind, "name": name, "status": status}, true, nil
}

// mcpStillAllowed says whether a listening client may go on: the token is
// unexpired and not revoked, the organization still allows the client and
// the assistant is not stopped.
func (s *Service) mcpStillAllowed(ctx context.Context, bearer string, claims map[string]interface{}, orgID, clientID string) bool {
	if exp, ok := claims["exp"].(float64); ok && time.Now().Unix() >= int64(exp) {
		return false
	}
	sub, _ := claims["sub"].(string)
	if s.redis == nil {
		return false
	}
	revoked, err := revocation.IsAccessTokenRevoked(ctx, s.redis.RevocationDB(), bearer, sub, issuedAt(claims))
	if err != nil || revoked {
		return false
	}
	allowed, err := s.mcpClientAllowed(ctx, orgID, clientID)
	if err != nil || !allowed {
		return false
	}
	set, err := loadAgenticSettings(ctx, s.db, orgID, s.agenticCap())
	if err != nil || set.KillSwitch || set.Effective == modeOff {
		return false
	}
	return true
}
