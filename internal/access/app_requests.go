package access

import (
	"crypto/sha256"
	"encoding/hex"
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

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/connectassist"
)

// Application requests: a person asks IT for an application their map does
// not have. The request is an agentic_proposals row of kind app_request whose
// target is the normalized name, so a second person asking for the same name
// joins the first request. What the person typed is untrusted text: it is
// stored, shown escaped, and never fetched; the server makes no network call
// for a request's address.

const (
	intentAppRequest  = "app_request"
	maxAppNameRunes   = 100
	maxAppURLLen      = 500
	maxAppReasonRunes = 500
	// appRequestsPerDay is how many application requests one person may make
	// in 24 hours (joining someone else's counts too).
	appRequestsPerDay = 3
	// appRequestLife is how long a request waits for IT before it lapses.
	appRequestLife = 30 * 24 * time.Hour
)

// appRequestKey is the name a request is merged on, and the target of its
// card: the folded name, hashed so any name fits the columns.
func appRequestKey(name string) string {
	sum := sha256.Sum256([]byte(connectassist.Fold(name)))
	return "request:" + hex.EncodeToString(sum[:])[:40]
}

type appRequestInput struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	Reason string `json:"reason"`
}

// validate trims the input and says what is wrong with it, or "".
func (in *appRequestInput) validate() string {
	in.Name = strings.Join(strings.Fields(in.Name), " ")
	in.URL = strings.TrimSpace(in.URL)
	in.Reason = strings.TrimSpace(in.Reason)
	switch n := utf8.RuneCountInString(in.Name); {
	case n < 2 || n > maxAppNameRunes:
		return "name the application in 2 to 100 characters"
	case utf8.RuneCountInString(in.Reason) > maxAppReasonRunes:
		return "the reason may be at most 500 characters"
	case len(in.URL) > maxAppURLLen:
		return "the address may be at most 500 characters"
	}
	if in.URL != "" {
		u, err := url.Parse(in.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "the address must be an http or https address"
		}
	}
	return ""
}

// handleMyAppRequestCreate — POST /my/app-requests (any signed-in person).
// Records a request for an application, or adds the caller to a pending
// request for the same name. The answer is the same in every case, so it says
// nothing about what exists. With X-Assist-Intent it is a card's click and
// spends the card.
func (s *Service) handleMyAppRequestCreate(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	if _, err := uuid.Parse(userID); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	var in appRequestInput
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "send a name, and optionally an address and a reason"})
		return
	}
	if msg := in.validate(); msg != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": msg})
		return
	}
	key := appRequestKey(in.Name)
	intentID, ok := s.checkIntent(c, org.ID, userID, intentAppRequest, key)
	if !ok {
		return
	}
	id, status, err := s.recordAppRequest(c, org.ID, userID, key, in)
	switch {
	case err != nil:
		s.logger.Error("app request: record failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to record the request"})
		return
	case status == http.StatusTooManyRequests:
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "you can ask for three applications a day; try again tomorrow"})
		return
	case id != "":
		s.logAuditEvent(c, "app_request.received", id, "app_request", map[string]interface{}{"request_id": id})
	}
	s.markIntentUsed(c, org.ID, intentID)
	c.JSON(http.StatusAccepted, gin.H{"status": "received"})
}

// recordAppRequest counts the person's requests of the last day and records
// this one, in one transaction that holds a lock for the person, so requests
// sent at once cannot all pass the count before any is written. It returns
// the request's id ("" when the person was already among its requesters) or
// 429 when the day's allowance is spent.
func (s *Service) recordAppRequest(c *gin.Context, orgID, userID, key string, in appRequestInput) (string, int, error) {
	ctx := c.Request.Context()
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('app_request:' || $1::text || ':' || $2::text))`, orgID, userID); err != nil {
		return "", 0, err
	}
	var recent int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM agentic_proposals p, jsonb_array_elements(p.params->'requesters') r
		 WHERE p.org_id = $1 AND p.kind = 'app_request' AND r->>'user_id' = $2
		   AND (r->>'at')::timestamptz > NOW() - INTERVAL '24 hours'`, orgID, userID).Scan(&recent); err != nil {
		return "", 0, err
	}
	if recent >= appRequestsPerDay {
		return "", http.StatusTooManyRequests, nil
	}
	// A request nobody decided in its time lapses, so the same name can be
	// asked for afresh.
	if _, err := tx.Exec(ctx, `
		UPDATE agentic_proposals SET status = 'expired'
		 WHERE org_id = $1 AND kind = 'app_request' AND status = 'pending' AND expires_at < NOW()`, orgID); err != nil {
		return "", 0, err
	}
	requester, _ := json.Marshal([]map[string]any{{"user_id": userID, "reason": in.Reason, "at": time.Now().UTC()}})
	var id string
	err = tx.QueryRow(ctx, `
		INSERT INTO agentic_proposals (org_id, kind, target_type, target_id, params, base_hash, expires_at)
		VALUES ($1, 'app_request', 'app_name', $2,
		        jsonb_build_object('name', $3::text, 'url', $4::text, 'requesters', $5::jsonb),
		        $2, NOW() + make_interval(secs => $6))
		ON CONFLICT (org_id, kind, target_id) WHERE status = 'pending'
		DO UPDATE SET params = jsonb_set(agentic_proposals.params, '{requesters}',
		                  (agentic_proposals.params->'requesters') || (EXCLUDED.params->'requesters'))
		 WHERE NOT (agentic_proposals.params->'requesters' @> jsonb_build_array(jsonb_build_object('user_id', $7::text)))
		RETURNING id::text`,
		orgID, key, in.Name, in.URL, string(requester), appRequestLife.Seconds(), userID).Scan(&id)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", 0, err
	}
	return id, 0, nil
}

type myAppRequest struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Status          string     `json:"status"`
	RequestedAt     time.Time  `json:"requested_at"`
	DecidedAt       *time.Time `json:"decided_at,omitempty"`
	Note            string     `json:"note,omitempty"`
	ApplicationName string     `json:"application_name,omitempty"`
}

// myAppRequests are the caller's own requests, newest first, without who
// else asked.
func (s *Service) myAppRequests(c *gin.Context, orgID, userID string) ([]myAppRequest, error) {
	rows, err := s.db.Pool.Query(c.Request.Context(), `
		SELECT id::text, COALESCE(params->>'name', ''), status, created_at, decided_at,
		       COALESCE(outcome->>'note', ''), COALESCE(outcome->>'application_name', '')
		  FROM agentic_proposals
		 WHERE org_id = $1 AND kind = 'app_request'
		   AND params->'requesters' @> jsonb_build_array(jsonb_build_object('user_id', $2::text))
		 ORDER BY created_at DESC LIMIT 20`, orgID, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []myAppRequest{}
	for rows.Next() {
		var r myAppRequest
		if err := rows.Scan(&r.ID, &r.Name, &r.Status, &r.RequestedAt, &r.DecidedAt, &r.Note, &r.ApplicationName); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// handleMyAppRequests — GET /my/app-requests (any signed-in person).
func (s *Service) handleMyAppRequests(c *gin.Context) {
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	userID := c.GetString("user_id")
	if _, err := uuid.Parse(userID); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "authentication required"})
		return
	}
	out, err := s.myAppRequests(c, org.ID, userID)
	if err != nil {
		s.logger.Error("my app requests: failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load your requests"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"requests": out})
}

type appRequestRequester struct {
	UserID   string    `json:"user_id"`
	Username string    `json:"username"`
	Reason   string    `json:"reason"`
	At       time.Time `json:"at"`
}

type appRequestRow struct {
	ID             string                `json:"id"`
	Name           string                `json:"name"`
	URL            string                `json:"url,omitempty"`
	Status         string                `json:"status"`
	RequesterCount int                   `json:"requester_count"`
	Requesters     []appRequestRequester `json:"requesters"`
	RequestedAt    time.Time             `json:"requested_at"`
	DecidedAt      *time.Time            `json:"decided_at,omitempty"`
	Outcome        json.RawMessage       `json:"outcome"`
}

// handleAppRequestQueue — GET /app-requests (operator). The pending requests
// and those decided in the last 30 days, most asked-for first.
func (s *Service) handleAppRequestQueue(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT p.id::text, COALESCE(p.params->>'name', ''), COALESCE(p.params->>'url', ''), p.status,
		       COALESCE(p.params->'requesters', '[]'::jsonb), p.created_at, p.decided_at, p.outcome
		  FROM agentic_proposals p
		 WHERE p.org_id = $1 AND p.kind = 'app_request'
		   AND (p.status = 'pending' OR p.decided_at > NOW() - INTERVAL '30 days')
		 ORDER BY (p.status = 'pending') DESC, jsonb_array_length(COALESCE(p.params->'requesters', '[]'::jsonb)) DESC, p.created_at DESC
		 LIMIT 200`, org.ID)
	if err != nil {
		s.logger.Error("app request queue: failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load the requests"})
		return
	}
	out := []appRequestRow{}
	userIDs := map[string]bool{}
	for rows.Next() {
		var r appRequestRow
		var requesters []byte
		if err := rows.Scan(&r.ID, &r.Name, &r.URL, &r.Status, &requesters, &r.RequestedAt, &r.DecidedAt, &r.Outcome); err != nil {
			rows.Close()
			s.logger.Error("app request queue: scan failed", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load the requests"})
			return
		}
		_ = json.Unmarshal(requesters, &r.Requesters)
		if r.Requesters == nil {
			r.Requesters = []appRequestRequester{}
		}
		r.RequesterCount = len(r.Requesters)
		for _, q := range r.Requesters {
			userIDs[q.UserID] = true
		}
		out = append(out, r)
	}
	rows.Close()
	names := s.usernames(c, org.ID, userIDs)
	for i := range out {
		for j := range out[i].Requesters {
			out[i].Requesters[j].Username = names[out[i].Requesters[j].UserID]
		}
	}
	c.JSON(http.StatusOK, gin.H{"requests": out})
}

// usernames looks up the names of the given people of the organization.
func (s *Service) usernames(c *gin.Context, orgID string, ids map[string]bool) map[string]string {
	list := make([]string, 0, len(ids))
	for id := range ids {
		if _, err := uuid.Parse(id); err == nil {
			list = append(list, id)
		}
	}
	out := map[string]string{}
	if len(list) == 0 {
		return out
	}
	rows, err := s.db.Pool.Query(c.Request.Context(),
		`SELECT id::text, username FROM users WHERE org_id = $1 AND id::text = ANY($2)`, orgID, list)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if rows.Scan(&id, &name) == nil {
			out[id] = name
		}
	}
	return out
}

// handleAppRequestDecide — POST /app-requests/:id/decide (operator).
// {"action":"resolve","application_id":...,"note":...} closes a pending
// request with the application that answers it (published for it, or one
// that already existed); {"action":"reject","note":...} turns it down. Either
// way every requester sees the outcome in their requests.
func (s *Service) handleAppRequestDecide(c *gin.Context) {
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	id := c.Param("id")
	if _, err := uuid.Parse(id); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no such request"})
		return
	}
	var body struct {
		Action        string `json:"action"`
		ApplicationID string `json:"application_id"`
		Note          string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || (body.Action != "resolve" && body.Action != "reject") ||
		utf8.RuneCountInString(body.Note) > maxAppReasonRunes {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action must be resolve or reject, with a note of up to 500 characters"})
		return
	}
	var status string
	if err := s.db.Pool.QueryRow(ctx,
		`SELECT status FROM agentic_proposals WHERE id = $1 AND org_id = $2 AND kind = 'app_request'`, id, org.ID).Scan(&status); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "no such request"})
		return
	}
	outcome := map[string]any{"note": strings.TrimSpace(body.Note)}
	newStatus := "rejected"
	if body.Action == "resolve" {
		var appName string
		if _, err := uuid.Parse(body.ApplicationID); err != nil || s.db.Pool.QueryRow(ctx,
			`SELECT name FROM applications WHERE id = $1 AND org_id = $2`, body.ApplicationID, org.ID).Scan(&appName) != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "name an application of this organization"})
			return
		}
		outcome["application_id"], outcome["application_name"], newStatus = body.ApplicationID, appName, "applied"
	}
	raw, _ := json.Marshal(outcome)
	tag, err := s.db.Pool.Exec(ctx, `
		UPDATE agentic_proposals SET status = $3, outcome = $4::jsonb, decided_by = $5, decided_at = NOW()
		 WHERE id = $1 AND org_id = $2 AND kind = 'app_request' AND status = 'pending'`,
		id, org.ID, newStatus, string(raw), nullableUUID(c.GetString("user_id")))
	if err != nil {
		s.logger.Error("app request: decide failed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to record the decision"})
		return
	}
	if tag.RowsAffected() != 1 {
		c.JSON(http.StatusConflict, gin.H{"error": "this request is already decided"})
		return
	}
	s.logAuditEvent(c, "app_request."+newStatus, id, "app_request", map[string]interface{}{"request_id": id, "application_id": body.ApplicationID})
	c.JSON(http.StatusOK, gin.H{"id": id, "status": newStatus})
}

// nullableUUID is id when it is a UUID, else NULL.
func nullableUUID(id string) interface{} {
	if _, err := uuid.Parse(id); err == nil {
		return id
	}
	return nil
}
