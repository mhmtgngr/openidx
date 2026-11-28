package access

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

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
	IntentID  string             `json:"intent_id"`
	Kind      string             `json:"kind"`
	TargetID  string             `json:"target_id"`
	Name      string             `json:"name"`
	What      connectassist.Kind `json:"what"`
	Group     []string           `json:"group"`
	Action    cardAction         `json:"action"`
	ExpiresAt time.Time          `json:"expires_at"`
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
func (s *Service) offerCard(c *gin.Context, orgID, userID, sessionID, kind, nodeID string) (*assistCard, error) {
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
		acc, _, ok, err := s.targetEvidence(c, orgID, userID, node.ID)
		if err != nil {
			return nil, err
		}
		if !ok || !acc.Assigned || !acc.ApprovalRequired {
			return nil, errNoCard
		}
		action = cardAction{Method: http.MethodPost, Path: "/api/v1/access/pam/entries/" + entryID + "/request"}
	}

	var session interface{}
	if _, err := uuid.Parse(sessionID); err == nil {
		session = sessionID
	}
	card := &assistCard{Kind: kind, TargetID: node.ID, Name: node.Name, What: node.Kind,
		Group: node.Group, Action: action}
	if card.Group == nil {
		card.Group = []string{}
	}
	if err := s.db.Pool.QueryRow(c.Request.Context(), `
		INSERT INTO agentic_intents (org_id, user_id, session_id, kind, target_id, expires_at)
		VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(secs => $6))
		RETURNING id::text, expires_at`,
		orgID, userID, session, kind, node.ID, intentLife.Seconds()).Scan(&card.IntentID, &card.ExpiresAt); err != nil {
		return nil, err
	}
	s.logAuditEvent(c, "assist.intent.offered", card.IntentID, "agentic_intent",
		map[string]interface{}{"intent_id": card.IntentID, "kind": kind, "target_id": node.ID})
	return card, nil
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
