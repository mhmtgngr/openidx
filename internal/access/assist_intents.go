package access

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/connectassist"
)

// assistIntentHeader names, on the request a card drives, the card it came
// from.
const assistIntentHeader = "X-Assist-Intent"

// intentLife is how long an offered card can be used.
const intentLife = 5 * time.Minute

// Card kinds this build mints. The table also knows fix, step_up and
// enroll_device, for the slices that offer those.
const (
	intentConnect       = "connect"
	intentRequestAccess = "request_access"
)

// errNoCard is the one answer for "no card for this place": it is not on the
// person's map, or it is but not for this kind of card. The two are not told
// apart, so a card cannot be used to learn what exists.
var errNoCard = errors.New("no card for this place")

// assistCard is what the console draws: a place on the person's own map and
// the one action that opens it. Name, what it is and where it sits come from
// the map, never from the question or from a model.
type assistCard struct {
	IntentID string             `json:"intent_id"`
	Kind     string             `json:"kind"`
	TargetID string             `json:"target_id"`
	Name     string             `json:"name"`
	What     connectassist.Kind `json:"what"`
	Group    []string           `json:"group"`
	Action   cardAction         `json:"action"`
	// Body is what the button sends, for a card whose request needs one (an
	// application request: the person's own words).
	Body      map[string]string `json:"body,omitempty"`
	ExpiresAt time.Time         `json:"expires_at"`

	// opts is how the card was asked for; it is recorded, not shown.
	opts cardOpts
}

// cardOpts is what an offer carries beyond the place: the client that
// prepared it (an outside one, through MCP), how long it lasts, and the
// person's own words a request sends.
type cardOpts struct {
	ActingClient string
	Life         time.Duration
	Body         map[string]string
}

// cardSnapshot is what the confirm page shows of a card: what the map said
// when it was offered, never what a client said.
type cardSnapshot struct {
	Name   string             `json:"name"`
	What   connectassist.Kind `json:"what"`
	Group  []string           `json:"group"`
	Action cardAction         `json:"action"`
	Body   map[string]string  `json:"body,omitempty"`
}

// cardAction is the request the card's button makes: POST to an endpoint of
// this service for a brokered place, or opening a URL for one in the browser.
type cardAction struct {
	Method string `json:"method"`
	Path   string `json:"path,omitempty"`
	URL    string `json:"url,omitempty"`
}

// offerCard mints a card for one node of the caller's map and records the
// offer. A connect card needs a place that is ready; a request card needs a
// privileged entry the person may connect to and whose sessions wait for an
// approval. Anything else is errNoCard, and nothing is recorded.
func (s *Service) offerCard(c *gin.Context, orgID, userID, sessionID, kind, nodeID string, opts cardOpts) (*assistCard, error) {
	if kind != intentConnect && kind != intentRequestAccess {
		return nil, errNoCard
	}
	m, err := s.assistMap(c, orgID, userID)
	if err != nil {
		return nil, err
	}
	var node *connectassist.Node
	for i := range m.Nodes {
		if m.Nodes[i].ID == nodeID {
			node = &m.Nodes[i]
			break
		}
	}
	if node == nil {
		return nil, errNoCard
	}
	entryID, isPam := strings.CutPrefix(node.ID, "pam:")

	var action cardAction
	switch kind {
	case intentConnect:
		if node.Status != statusReady {
			return nil, errNoCard
		}
		if isPam {
			action = cardAction{Method: http.MethodPost, Path: "/api/v1/access/pam/entries/" + entryID + "/connect"}
		} else {
			if node.URL == "" {
				return nil, errNoCard
			}
			action = cardAction{Method: http.MethodGet, URL: node.URL}
		}
	case intentRequestAccess:
		if !isPam {
			return nil, errNoCard
		}
		acc, ok, err := s.targetAccess(c, orgID, userID, node.ID)
		if err != nil {
			return nil, err
		}
		if !ok || !acc.Assigned || !acc.ApprovalRequired {
			return nil, errNoCard
		}
		action = cardAction{Method: http.MethodPost, Path: "/api/v1/access/pam/entries/" + entryID + "/request"}
	}

	card := &assistCard{Kind: kind, TargetID: node.ID, Name: node.Name, What: node.Kind,
		Group: node.Group, Action: action, Body: opts.Body, opts: opts}
	if card.Group == nil {
		card.Group = []string{}
	}
	if err := s.recordCard(c, orgID, userID, sessionID, card); err != nil {
		return nil, err
	}
	return card, nil
}

// recordCard writes the offer of a card (its kind and target) and fills in
// its id and expiry.
func (s *Service) recordCard(c *gin.Context, orgID, userID, sessionID string, card *assistCard) error {
	var session interface{}
	if _, err := uuid.Parse(sessionID); err == nil {
		session = sessionID
	}
	life := card.opts.Life
	if life <= 0 {
		life = intentLife
	}
	group := card.Group
	if group == nil {
		group = []string{}
	}
	snapshot, err := json.Marshal(map[string]cardSnapshot{"card": {Name: card.Name, What: card.What, Group: group,
		Action: card.Action, Body: card.Body}})
	if err != nil {
		return err
	}
	if err := s.db.Pool.QueryRow(c.Request.Context(), `
		INSERT INTO agentic_intents (org_id, user_id, session_id, kind, target_id, expires_at, payload, acting_client)
		VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6), $7::jsonb, NULLIF($8, ''))
		RETURNING id::text, expires_at`,
		orgID, userID, session, card.Kind, card.TargetID, life.Seconds(), string(snapshot), card.opts.ActingClient).Scan(&card.IntentID, &card.ExpiresAt); err != nil {
		return err
	}
	detail := map[string]interface{}{"intent_id": card.IntentID, "kind": card.Kind, "target_id": card.TargetID}
	if card.opts.ActingClient != "" {
		detail["acting_client"] = card.opts.ActingClient
	}
	s.logAuditEvent(c, "assist.intent.offered", card.IntentID, "agentic_intent", detail)
	return nil
}

// checkIntent reads the card a request names, if it names one. No header is
// fine: the request is a plain click. A header that does not name this
// person's own, offered, unexpired card for this kind and this place is
// refused with 409 before any gate runs, so nothing is spent on it. ok=false
// means the response is written.
func (s *Service) checkIntent(c *gin.Context, orgID, userID, kind, targetID string) (string, bool) {
	raw := strings.TrimSpace(c.GetHeader(assistIntentHeader))
	if raw == "" {
		return "", true
	}
	refuse := func() (string, bool) {
		c.AbortWithStatusJSON(http.StatusConflict, gin.H{
			"error": "this card is no longer valid; open it again", "code": "assist_intent_invalid"})
		return "", false
	}
	if _, err := uuid.Parse(raw); err != nil || userID == "" {
		return refuse()
	}
	ctx := c.Request.Context()
	var status string
	var expired bool
	err := s.db.Pool.QueryRow(ctx, `
		SELECT status, expires_at <= NOW()
		  FROM agentic_intents
		 WHERE id = $1 AND org_id = $2 AND user_id = $3 AND kind = $4 AND target_id = $5`,
		raw, orgID, userID, kind, targetID).Scan(&status, &expired)
	if err != nil {
		return refuse()
	}
	if status == "offered" && expired {
		if tag, err := s.db.Pool.Exec(ctx,
			`UPDATE agentic_intents SET status = 'expired' WHERE id = $1 AND org_id = $2 AND status = 'offered'`,
			raw, orgID); err != nil {
			s.logger.Warn("assist intent: could not mark expired", zap.Error(err))
		} else if tag.RowsAffected() == 1 {
			s.logAuditEvent(c, "assist.intent.expired", raw, "agentic_intent",
				map[string]interface{}{"intent_id": raw, "kind": kind, "target_id": targetID})
		}
		return refuse()
	}
	if status != "offered" {
		return refuse()
	}
	return raw, true
}

// markIntentUsed spends a card once its action has succeeded. It is true only
// for the one call that spent it.
func (s *Service) markIntentUsed(c *gin.Context, orgID, intentID string) bool {
	if intentID == "" {
		return false
	}
	tag, err := s.db.Pool.Exec(c.Request.Context(), `
		UPDATE agentic_intents SET status = 'used', used_at = NOW()
		 WHERE id = $1 AND org_id = $2 AND status = 'offered' AND expires_at > NOW()`, intentID, orgID)
	if err != nil {
		s.logger.Warn("assist intent: could not mark used", zap.Error(err))
		return false
	}
	if tag.RowsAffected() != 1 {
		return false
	}
	s.logAuditEvent(c, "assist.intent.used", intentID, "agentic_intent", map[string]interface{}{"intent_id": intentID})
	return true
}

// spendIntentOnSession spends the card a launch came from and writes it on the
// session the launch recorded.
func (s *Service) spendIntentOnSession(c *gin.Context, orgID, intentID, sessionID string) {
	if !s.markIntentUsed(c, orgID, intentID) || sessionID == "" {
		return
	}
	if _, err := s.db.Pool.Exec(c.Request.Context(),
		`UPDATE pam_entry_sessions SET assist_intent_id = $1 WHERE id = $2 AND org_id = $3`,
		intentID, sessionID, orgID); err != nil {
		s.logger.Warn("assist intent: could not note the card on the session", zap.Error(err))
	}
}

// One person may ask for maxCardsPerUser cards in cardWindow; a refused ask
// counts too, so the endpoint cannot be used to probe the map quickly.
const (
	maxCardsPerUser = 30
	cardWindow      = 10 * time.Minute
)

// assistBudget is a per-person allowance over a sliding window. The zero
// value is ready.
type assistBudget struct {
	mu    sync.Mutex
	spent map[string][]time.Time
}

// take spends one of the person's max uses in window, or reports there is
// none left.
func (b *assistBudget) take(userID string, max int, window time.Duration) bool {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spent == nil {
		b.spent = map[string][]time.Time{}
	}
	recent := b.spent[userID][:0]
	for _, t := range b.spent[userID] {
		if now.Sub(t) < window {
			recent = append(recent, t)
		}
	}
	if len(recent) >= max {
		b.spent[userID] = recent
		return false
	}
	b.spent[userID] = append(recent, now)
	return true
}

// handleAssistCards — POST /my/assist/cards (any signed-in person). Asks for
// a card for one place on the caller's own map: {"target":"pam:<uuid>",
// "kind":"connect"|"request_access"}. ASSIST_CONNECT decides what comes back:
// off answers that cards are not available and records nothing; observe
// records the offer and returns no card; on returns it. A place the caller may
// not see answers exactly like one that does not exist.
func (s *Service) handleAssistCards(c *gin.Context) {
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	var body struct {
		Target string `json:"target"`
		Kind   string `json:"kind"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Target == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "name a target"})
		return
	}
	if body.Kind == "" {
		body.Kind = intentConnect
	}
	if body.Kind != intentConnect && body.Kind != intentRequestAccess {
		c.JSON(http.StatusBadRequest, gin.H{"error": "kind must be connect or request_access"})
		return
	}
	// The assistant's own stops apply to its cards too: the organization's
	// kill switch and an effective mode of off (the deployment's AGENTIC_MODE
	// can only lower it) answer exactly like ASSIST_CONNECT=off.
	mode := s.config.AssistConnectMode()
	if mode != "off" {
		set, err := loadAgenticSettings(c.Request.Context(), s.db, org.ID, s.agenticCap())
		if err != nil {
			s.logger.Error("assist cards: settings failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to prepare the card"})
			return
		}
		if set.KillSwitch || set.Effective == modeOff {
			mode = "off"
		}
	}
	if mode == "off" {
		c.JSON(http.StatusNotFound, gin.H{"error": "not available"})
		return
	}
	if !s.assistCardBudget.take(userID, maxCardsPerUser, cardWindow) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many cards asked for; try again in a few minutes"})
		return
	}
	card, err := s.offerCard(c, org.ID, userID, "", body.Kind, body.Target, cardOpts{})
	switch {
	case errors.Is(err, errNoCard):
		c.JSON(http.StatusNotFound, gin.H{"error": "no card for this place"})
	case err != nil:
		s.logger.Error("assist cards: offer failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to prepare the card"})
	case mode == "observe":
		c.JSON(http.StatusOK, gin.H{"cards": []assistCard{}, "observe": true})
	default:
		c.JSON(http.StatusOK, gin.H{"cards": []*assistCard{card}})
	}
}

// intentRetention is how long an offered card is kept after it could last
// have been used. The audit log (assist.intent.*) is the lasting record.
const intentRetention = 30 * 24 * time.Hour

// expireAssistIntents removes cards past their retention, with the other
// assistant sweeps.
func (h *AgentAPIHandler) expireAssistIntents(ctx context.Context) {
	if h.db == nil || h.db.Pool == nil {
		return
	}
	if _, err := h.db.Pool.Exec(ctx,
		//orgscope:ignore install-wide sweep: retention is a property of each row's own expires_at
		`DELETE FROM agentic_intents WHERE expires_at < NOW() - make_interval(secs => $1)`,
		intentRetention.Seconds()); err != nil {
		h.logger.Debug("expire assistant cards failed", zap.Error(err))
	}
}
