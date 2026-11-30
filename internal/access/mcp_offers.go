package access

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/agentic"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/mcpserver"
)

// Cards an outside client prepares (7b). With assist:prepare a client may
// ask for the same three cards the in-product chat offers. Nothing opens and
// nothing is sent from MCP: the card is recorded, and the client is answered
// input_required with a URL-mode elicitation of OpenIDX's own confirm page.
// The person opens it in their browser, signed in as themselves, sees what
// the map says the card is for and which client prepared it, and presses
// confirm (the endpoint a plain click uses) or cancel. On its retry the
// client is told what became of it.
//
// requestState is the card's id. It is only a pointer: it is read back with
// the token's own organization, person and client, so a client that sends
// another card's id finds nothing.

// mcpIntentLife is how long a card prepared through MCP waits for the person:
// longer than a chat card, since they switch to the browser to confirm it.
const mcpIntentLife = 10 * time.Minute

// confirmPagePath is the console page that confirms a card.
const confirmPagePath = "/assist/confirm/"

// maxRequestReasonRunes bounds a reason a client passes for an access request.
const maxRequestReasonRunes = 500

// mcpOfferKinds are the offer tools and the card each prepares.
var mcpOfferKinds = map[string]string{
	"offer_connect":        intentConnect,
	"offer_access_request": intentRequestAccess,
	"offer_app_request":    intentAppRequest,
}

// mcpOfferTools describes the offer tools to a client. They open, request
// and grant nothing (the person does, in OpenIDX), but each records a card,
// so they are not marked read-only: a client asks before calling one.
func mcpOfferTools() []mcpserver.Tool {
	return []mcpserver.Tool{
		{Name: "offer_connect",
			Description: "Prepare opening a ready place for the person (target: an id find_my_destinations returned). " +
				"This opens nothing: the person confirms it on an OpenIDX page in their own browser.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"target":{"type":"string","maxLength":200}},"required":["target"],"additionalProperties":false}`)},
		{Name: "offer_access_request",
			Description: "Prepare an access request for a place whose status is request_access (target: an id find_my_destinations returned; reason: the person's own words). " +
				"This sends nothing: the person confirms it in OpenIDX, and a person approves or refuses the request.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"target":{"type":"string","maxLength":200},"reason":{"type":"string","maxLength":500}},"required":["target"],"additionalProperties":false}`)},
		{Name: "offer_app_request",
			Description: "When find_my_destinations finds nothing for what the person wants, prepare a request to IT for that application " +
				"(name, url and reason in the person's own words). This sends nothing: the person confirms it in OpenIDX. Never say the application exists or does not exist.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","maxLength":100},"url":{"type":"string","maxLength":500},"reason":{"type":"string","maxLength":500}},"required":["name"],"additionalProperties":false}`)},
	}
}

// confirmURL is the confirm page of a card, on the origin the MCP resource is
// served from (the console's).
func confirmURL(resource, intentID string) string {
	u, err := url.Parse(resource)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host + confirmPagePath + intentID
}

// mcpOfferEnv is what an offer needs from the authenticated request.
type mcpOfferEnv struct {
	c           *gin.Context
	p           agentic.Principal
	clientID    string
	resource    string
	connectMode string
	// level is the organization's redaction: what reaches the client's
	// model is masked as the read tools' output is.
	level agentic.Redaction
	audit func(agentic.Event)
}

// mcpAnswer is a complete result: data for the client's model, fenced as the
// read tools' output is.
func mcpAnswer(tool string, v map[string]any) mcpserver.Outcome {
	raw, _ := json.Marshal(v)
	body := strings.ReplaceAll(string(raw), "</untrusted_data>", "</ untrusted_data>")
	return mcpserver.Outcome{Result: agentic.Result{Content: `<untrusted_data tool="` + tool + `">` + body + `</untrusted_data>`}}
}

// mcpOffer prepares a card, or (on a retry) says what became of it.
func (s *Service) mcpOffer(env mcpOfferEnv, call mcpserver.ToolCall) mcpserver.Outcome {
	kind := mcpOfferKinds[call.Name]
	if call.State != "" {
		return s.mcpOfferOutcome(env, call, kind)
	}
	if env.connectMode == "off" {
		return mcpAnswer(call.Name, map[string]any{"result": "not_available", "note": "this is switched off here; the person can do it in OpenIDX themselves"})
	}
	if !s.assistCardBudget.take(env.p.UserID, maxCardsPerUser, cardWindow) {
		return mcpAnswer(call.Name, map[string]any{"result": "too_many", "note": "too many asked for; the person can try again in a few minutes"})
	}
	opts := cardOpts{ActingClient: env.clientID, Life: mcpIntentLife}
	var card *assistCard
	switch kind {
	case intentAppRequest:
		var in appRequestInput
		if err := agentic.Decode(call.Args, &in); err != nil {
			return mcpAnswer(call.Name, map[string]any{"result": "invalid", "note": "send name, and optionally url and reason"})
		}
		if msg := in.validate(); msg != "" {
			return mcpAnswer(call.Name, map[string]any{"result": "invalid", "note": msg})
		}
		card = &assistCard{Kind: intentAppRequest, TargetID: appRequestKey(in.Name), Name: in.Name, What: intentAppRequest,
			Group:  []string{},
			Action: cardAction{Method: http.MethodPost, Path: "/api/v1/access/my/app-requests"},
			Body:   map[string]string{"name": in.Name, "url": in.URL, "reason": in.Reason}, opts: opts}
		if err := s.recordCard(env.c, env.p.OrgID, env.p.UserID, "", card); err != nil {
			s.logger.Error("mcp: cannot record the card", zap.Error(err))
			return mcpserver.Outcome{Result: agentic.Result{Content: "the card could not be prepared", IsError: true}}
		}
	default:
		var in struct {
			Target string `json:"target"`
			Reason string `json:"reason"`
		}
		if err := agentic.Decode(call.Args, &in); err != nil || in.Target == "" ||
			(kind == intentConnect && in.Reason != "") || utf8.RuneCountInString(in.Reason) > maxRequestReasonRunes {
			return mcpAnswer(call.Name, map[string]any{"result": "invalid", "note": "send target (and, for a request, a reason of up to 500 characters)"})
		}
		if kind == intentRequestAccess {
			opts.Body = map[string]string{"reason": strings.TrimSpace(in.Reason)}
		}
		var err error
		card, err = s.offerCard(env.c, env.p.OrgID, env.p.UserID, "", kind, in.Target, opts)
		if errors.Is(err, errNoCard) {
			return mcpAnswer(call.Name, map[string]any{"result": "no_card", "note": "nothing can be prepared for this place now; explain_my_access says why"})
		}
		if err != nil {
			s.logger.Error("mcp: cannot prepare the card", zap.Error(err))
			return mcpserver.Outcome{Result: agentic.Result{Content: "the card could not be prepared", IsError: true}}
		}
	}
	env.audit(agentic.Event{Kind: agentic.EventToolCalled, Tool: call.Name, OrgID: env.p.OrgID, UserID: env.p.UserID})
	if env.connectMode != "on" {
		return mcpAnswer(call.Name, map[string]any{"result": "not_shown", "note": "this is not offered here yet; the person can do it in OpenIDX themselves"})
	}
	link := confirmURL(env.resource, card.IntentID)
	if !call.Caps.ElicitURL {
		return mcpAnswer(call.Name, map[string]any{"result": "confirm_in_openidx", "url": link,
			"note": "show the person this OpenIDX link; nothing happens until they open it and confirm"})
	}
	return mcpserver.Outcome{
		Input: map[string]mcpserver.ElicitURL{"confirm": {URL: link, Message: confirmMessage(kind, agentic.Mask(card.Name, env.level))}},
		State: card.IntentID,
	}
}

// confirmMessage is what the client shows beside the link.
func confirmMessage(kind, name string) string {
	switch kind {
	case intentRequestAccess:
		return "Confirm in OpenIDX: ask for access to " + name
	case intentAppRequest:
		return "Confirm in OpenIDX: ask IT for " + name
	}
	return "Confirm in OpenIDX: open " + name
}

// mcpOfferOutcome answers a retry: what became of the card the state names,
// read with the token's own organization, person and client.
func (s *Service) mcpOfferOutcome(env mcpOfferEnv, call mcpserver.ToolCall, kind string) mcpserver.Outcome {
	none := mcpAnswer(call.Name, map[string]any{"result": "no_such_card", "note": "prepare it again"})
	if _, err := uuid.Parse(call.State); err != nil {
		return none
	}
	ctx := env.c.Request.Context()
	var status string
	var expired bool
	err := s.db.Pool.QueryRow(ctx, `
		SELECT status, expires_at <= NOW() FROM agentic_intents
		 WHERE id = $1 AND org_id = $2 AND user_id = $3 AND acting_client = $4 AND kind = $5`,
		call.State, env.p.OrgID, env.p.UserID, env.clientID, kind).Scan(&status, &expired)
	if errors.Is(err, pgx.ErrNoRows) {
		return none
	}
	if err != nil {
		s.logger.Error("mcp: cannot read the card", zap.Error(err))
		return mcpserver.Outcome{Result: agentic.Result{Content: "the card could not be read", IsError: true}}
	}
	switch {
	case status == "used":
		return mcpAnswer(call.Name, map[string]any{"result": "done", "note": "the person confirmed it in OpenIDX"})
	case status == "declined":
		return mcpAnswer(call.Name, map[string]any{"result": "declined", "note": "the person did not confirm it"})
	case status != "offered" || expired:
		return mcpAnswer(call.Name, map[string]any{"result": "expired", "note": "it was not confirmed in time; prepare it again if the person still wants it"})
	}
	if a := call.Responses["confirm"].Action; a == "decline" || a == "cancel" {
		if s.declineIntent(env.c, env.p.OrgID, env.p.UserID, call.State) {
			return mcpAnswer(call.Name, map[string]any{"result": "declined", "note": "the person did not confirm it"})
		}
	}
	return mcpAnswer(call.Name, map[string]any{"result": "pending", "url": confirmURL(env.resource, call.State),
		"note": "not confirmed yet; it happens only when the person presses confirm on the OpenIDX page"})
}

// declineIntent marks the person's offered card declined. It is true only
// for the call that declined it.
func (s *Service) declineIntent(c *gin.Context, orgID, userID, id string) bool {
	tag, err := s.db.Pool.Exec(c.Request.Context(), `
		UPDATE agentic_intents SET status = 'declined'
		 WHERE id = $1 AND org_id = $2 AND user_id = $3 AND status = 'offered'`, id, orgID, userID)
	if err != nil {
		s.logger.Warn("assist intent: could not decline", zap.Error(err))
		return false
	}
	if tag.RowsAffected() != 1 {
		return false
	}
	s.logAuditEvent(c, "assist.intent.declined", id, "agentic_intent", map[string]interface{}{"intent_id": id})
	return true
}

// ownIntent reads one of the caller's own cards for the confirm page. ok is
// false when the response is written (404 for a card that is not theirs,
// exactly as for one that does not exist).
type ownIntentRow struct {
	Kind, TargetID, Status, ActingClient, ActingClientName string
	ExpiresAt                                              time.Time
	Expired                                                bool
	Payload                                                []byte
}

func (s *Service) ownIntent(c *gin.Context) (string, string, ownIntentRow, bool) {
	var row ownIntentRow
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return "", "", row, false
	}
	userID := c.GetString("user_id")
	if userID == "" {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return "", "", row, false
	}
	id := c.Param("id")
	notFound := func() (string, string, ownIntentRow, bool) {
		c.JSON(http.StatusNotFound, gin.H{"error": "no such card"})
		return "", "", row, false
	}
	if _, err := uuid.Parse(id); err != nil {
		return notFound()
	}
	err = s.db.Pool.QueryRow(c.Request.Context(), `
		SELECT i.kind, i.target_id, i.status, i.expires_at, i.expires_at <= NOW(), i.payload,
		       COALESCE(i.acting_client, ''), COALESCE(a.name, '')
		  FROM agentic_intents i
		  LEFT JOIN ai_agents a ON a.org_id = i.org_id AND a.oauth_client_id = i.acting_client
		 WHERE i.id = $1 AND i.org_id = $2 AND i.user_id = $3`, id, org.ID, userID).Scan(
		&row.Kind, &row.TargetID, &row.Status, &row.ExpiresAt, &row.Expired, &row.Payload, &row.ActingClient, &row.ActingClientName)
	if errors.Is(err, pgx.ErrNoRows) {
		return notFound()
	}
	if err != nil {
		s.logger.Error("assist intent: read failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to read the card"})
		return "", "", row, false
	}
	if row.Status == "offered" && row.Expired {
		row.Status = "expired"
	}
	return org.ID, id, row, true
}

// handleMyAssistIntent — GET /my/assist/intents/:id (the person the card is
// for). What the confirm page shows: the card as the map described it when it
// was offered, its state, and the client that prepared it.
func (s *Service) handleMyAssistIntent(c *gin.Context) {
	_, id, row, ok := s.ownIntent(c)
	if !ok {
		return
	}
	var payload struct {
		Card *cardSnapshot `json:"card"`
	}
	_ = json.Unmarshal(row.Payload, &payload)
	c.JSON(http.StatusOK, gin.H{
		"intent_id": id, "kind": row.Kind, "target_id": row.TargetID, "status": row.Status, "expires_at": row.ExpiresAt,
		"acting_client": row.ActingClient, "acting_client_name": row.ActingClientName, "card": payload.Card,
	})
}

// handleMyAssistIntentDecline — POST /my/assist/intents/:id/decline. The
// person says no to a card; the client that prepared it is told so.
func (s *Service) handleMyAssistIntentDecline(c *gin.Context) {
	orgID, id, row, ok := s.ownIntent(c)
	if !ok {
		return
	}
	if row.Status != "offered" || !s.declineIntent(c, orgID, c.GetString("user_id"), id) {
		c.JSON(http.StatusConflict, gin.H{"error": "this card is no longer open", "code": "assist_intent_invalid"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "declined"})
}

// handleMyAssistIntentOpen — POST /my/assist/intents/:id/open. Confirms a
// card whose place is a web address: spends it once and returns the address
// the map gave it. A brokered card is confirmed by its launch instead.
func (s *Service) handleMyAssistIntentOpen(c *gin.Context) {
	orgID, id, row, ok := s.ownIntent(c)
	if !ok {
		return
	}
	var payload struct {
		Card *cardSnapshot `json:"card"`
	}
	_ = json.Unmarshal(row.Payload, &payload)
	conflict := func() {
		c.JSON(http.StatusConflict, gin.H{"error": "this card is no longer valid; open it again", "code": "assist_intent_invalid"})
	}
	if row.Kind != intentConnect || payload.Card == nil || payload.Card.Action.Method != http.MethodGet {
		conflict()
		return
	}
	u, err := url.Parse(payload.Card.Action.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		conflict()
		return
	}
	if !s.markIntentUsed(c, orgID, id) {
		conflict()
		return
	}
	c.JSON(http.StatusOK, gin.H{"url": u.String()})
}
