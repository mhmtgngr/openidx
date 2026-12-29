package access

// The record of an external (vendor) user's web sessions: every vendor session
// is recorded (invariant I6 of the third-party access framework), for web
// applications through the built-in proxy (ADR 0005).
//
// A session here is one sign-in: the login session the proxy sessions of every
// application host were signed in from. Its sponsor is told when it starts.
// Each request the proxy carries for it is written before it is sent, and each
// one the edge carries after asking forward-auth before it is admitted: time,
// method, path without query, status, application and client address, and
// nothing of its body, headers, cookies or tokens. A request that cannot be
// written is not sent. Nothing here is done for anyone who is not external:
// the sign-in notes which the person is, so their requests cost no lookup.

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/leader"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/externalid"
)

const (
	journalPathLimit    = 2048
	journalWriteTimeout = 2 * time.Second
	journalPurgeEvery   = time.Hour
)

// journalKeep is how many of a session's newest requests are kept.
var journalKeep = 1000

// webSessionKey names the sign-in a proxy session belongs to.
func webSessionKey(loginSessionID, proxySessionID string) string {
	if loginSessionID != "" {
		return loginSessionID
	}
	return proxySessionID
}

// isExternalUser reports whether userID is an external user. An error means
// the question could not be answered.
func (s *Service) isExternalUser(ctx context.Context, userID string) (bool, error) {
	id, err := uuid.Parse(userID)
	if err != nil {
		return false, nil // no account has this id
	}
	var userType string
	err = s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore proxy data-plane; the signed-in user by their globally unique id, to learn whether their requests are journaled
		`SELECT COALESCE(user_type, '') FROM users WHERE id = $1`, id).Scan(&userType)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return userType == externalid.TypeExternal, nil
}

// openVendorWebSession records that an external user's sign-in reached the
// proxy. It reports true the first time, which is when the sponsor is told.
func (s *Service) openVendorWebSession(ctx context.Context, orgID, key, userID string) (bool, error) {
	tag, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore proxy data-plane sign-in; written with the organization of the route signed in on
		`INSERT INTO vendor_web_sessions (org_id, session_key, user_id) VALUES ($1, $2, $3)
		 ON CONFLICT (org_id, session_key) DO NOTHING`, orgID, key, userID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// journalEntry is one journaled request whose answer is not known yet.
type journalEntry struct {
	s          *Service
	ctx        context.Context
	orgID, key string
	seq        int64
	written    bool
}

// status writes the answer's status, once. The request is already recorded and
// sent, so a failure leaves the row without one.
func (e *journalEntry) status(code int) {
	if e == nil || e.written {
		return
	}
	e.written = true
	ctx, cancel := context.WithTimeout(context.WithoutCancel(e.ctx), journalWriteTimeout)
	defer cancel()
	if _, err := e.s.db.Pool.Exec(ctx,
		`UPDATE vendor_web_requests SET status = $4 WHERE org_id = $1 AND session_key = $2 AND seq = $3`,
		e.orgID, e.key, e.seq, code); err != nil {
		e.s.logger.Warn("the status of a journaled request was not written", zap.Error(err))
	}
}

// journalRequest writes the request about to be carried for session, when it
// is an external user's. It answers 503 and reports false when the request
// must be recorded and cannot be. The entry is nil for everyone else.
func (s *Service) journalRequest(c *gin.Context, route *ProxyRoute, session *ProxySession) (*journalEntry, bool) {
	// EscapedPath never holds the query, and keeps an encoded "?" encoded.
	return s.journal(c, route, session, c.Request.Method, c.Request.URL.EscapedPath())
}

// journalForwardAuthRequest is journalRequest for a request the edge carries
// itself and asks forward-auth about: method and target are the edge's
// statement of it. Without both there is nothing to record. No status is
// written: the application's answer never passes here.
func (s *Service) journalForwardAuthRequest(c *gin.Context, route *ProxyRoute, session *ProxySession) bool {
	method, path := c.GetHeader("X-Forwarded-Method"), ""
	if u, err := url.ParseRequestURI(c.GetHeader("X-Forwarded-Uri")); err == nil {
		path = u.EscapedPath()
	}
	_, ok := s.journal(c, route, session, method, path)
	return ok
}

// journal writes one request of session, under journalRequest's rules.
func (s *Service) journal(c *gin.Context, route *ProxyRoute, session *ProxySession, method, path string) (*journalEntry, bool) {
	if session == nil || session.bearer != "" {
		return nil, true
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), journalWriteTimeout)
	defer cancel()
	refuse := func(err error) (*journalEntry, bool) {
		s.logger.Error("a vendor's request could not be journaled; it is refused, not forwarded",
			logsafe.String("session_id", session.ID), zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "this request could not be recorded, so it was not sent"})
		return nil, false
	}
	external, login := session.external, session.loginSessionID
	if !session.externalKnown {
		// A session signed in by an earlier release carries no note, and its
		// row names no login session: it is listed, so recorded, by its own id.
		login = ""
		var err error
		if external, err = s.isExternalUser(ctx, session.UserID); err != nil {
			return refuse(err)
		}
	}
	if !external {
		return nil, true
	}
	if method == "" || path == "" {
		return refuse(errors.New("the edge did not state the method and the address"))
	}
	e := &journalEntry{s: s, ctx: c.Request.Context(), orgID: route.OrgID,
		key: webSessionKey(login, session.ID)}
	// One statement: the session's count numbers the row and drops the one
	// that falls out of the kept window.
	err := s.db.Pool.QueryRow(ctx, `
		WITH ws AS (
			INSERT INTO vendor_web_sessions (org_id, session_key, user_id, request_count)
			VALUES ($1, $2, $3, 1)
			ON CONFLICT (org_id, session_key) DO UPDATE
			   SET request_count = vendor_web_sessions.request_count + 1, last_request_at = NOW()
			 WHERE vendor_web_sessions.user_id = EXCLUDED.user_id
			RETURNING request_count
		), old AS (
			DELETE FROM vendor_web_requests r USING ws
			 WHERE r.org_id = $1 AND r.session_key = $2 AND r.seq <= ws.request_count - $4::bigint
		)
		INSERT INTO vendor_web_requests (org_id, session_key, seq, method, path, route_id, application, client_ip)
		SELECT $1, $2, ws.request_count, $5, $6, $7::uuid, $8, $9 FROM ws
		RETURNING seq`,
		e.orgID, e.key, session.UserID, journalKeep,
		truncateText(method, 32), truncateText(path, journalPathLimit), route.ID, truncateText(route.Name, 255),
		truncateText(c.ClientIP(), 64)).Scan(&e.seq)
	if err != nil {
		return refuse(err)
	}
	return e, true
}

// truncateText cuts s to at most n bytes of valid UTF-8.
func truncateText(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

// purgeVendorWebJournal deletes what is older than the retention setting, in
// every organization. A period of zero or less keeps everything.
func (s *Service) purgeVendorWebJournal(ctx context.Context) error {
	days := s.config.VendorWebJournalRetentionDays
	if days <= 0 {
		return nil
	}
	ctx = orgctx.WithBypassRLS(ctx)
	if _, err := s.db.Pool.Exec(ctx,
		//orgscope:ignore install-wide retention sweep of the vendor web journal
		`DELETE FROM vendor_web_requests WHERE requested_at < NOW() - make_interval(days => $1)`, days); err != nil {
		return err
	}
	_, err := s.db.Pool.Exec(ctx,
		//orgscope:ignore install-wide retention sweep of the vendor web journal
		`DELETE FROM vendor_web_sessions WHERE last_request_at < NOW() - make_interval(days => $1)`, days)
	return err
}

// StartVendorWebJournalPurger applies the journal's retention every hour, on
// one replica per interval, until ctx ends.
func (s *Service) StartVendorWebJournalPurger(ctx context.Context) {
	var rdb *redis.Client
	if s.redis != nil {
		rdb = s.redis.Client
	}
	leader.RunPeriodic(ctx, rdb, s.logger, "access:vendor-web-journal-purge", journalPurgeEvery, func(ctx context.Context) {
		if err := s.purgeVendorWebJournal(ctx); err != nil {
			s.logger.Warn("the retention sweep of the vendor web journal failed", zap.Error(err))
		}
	})
}
