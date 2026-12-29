package access

// An external user's live web sessions, as their sponsor and as an
// administrator sees them, with their recent requests, and ending one.
//
// Ending a session ends the sign-in: every application host refuses its next
// request, open connections are cut, and the browser session it came from can
// sign in to nothing again, so the person signs in anew.

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/sessionend"
	"github.com/openidx/openidx/internal/revocation"
)

// journalShown is how many of a session's newest requests are listed.
const journalShown = 20

// VendorWebSession is a live web session of an external user.
type VendorWebSession struct {
	ID                string             `json:"id"`
	UserID            string             `json:"user_id"`
	User              string             `json:"user"`
	ClientIP          string             `json:"client_ip"`
	StartedAt         time.Time          `json:"started_at"`
	LastActiveAt      time.Time          `json:"last_active_at"`
	SponsorNotifiedAt *time.Time         `json:"sponsor_notified_at,omitempty"`
	Requests          []VendorWebRequest `json:"recent_requests"`

	loginSessionID string
}

// VendorWebRequest is one journaled request.
type VendorWebRequest struct {
	At          time.Time `json:"at"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Status      *int      `json:"status,omitempty"`
	Application string    `json:"application"`
	ClientIP    string    `json:"client_ip"`
}

// vendorWebSessions reads the organization's live external web sessions: all
// of them when sponsorID is empty, otherwise those of the users sponsorID
// sponsors; only the session key when it is given.
//
// A proxy session is live while the proxy admits it: its row is neither revoked
// nor expired and its route's idle window has not passed (the column lags by up
// to a minute). The login session's own expiry does not end it, so it does not
// hide it either.
func (s *Service) vendorWebSessions(ctx context.Context, orgID, sponsorID, key string) ([]VendorWebSession, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT COALESCE(NULLIF(ps.login_session_id, ''), ps.id::text) AS key,
		       COALESCE(MAX(ps.login_session_id), ''), u.id::text, COALESCE(NULLIF(u.email, ''), u.username),
		       COALESCE((array_agg(ps.ip_address::text ORDER BY ps.last_active_at DESC))[1], ''),
		       MIN(ps.started_at), MAX(ps.last_active_at), MAX(ws.sponsor_notified_at)
		  FROM proxy_sessions ps
		  JOIN users u ON u.id = ps.user_id AND u.org_id = ps.org_id
		  LEFT JOIN proxy_routes r ON r.id = ps.route_id AND r.org_id = ps.org_id
		  LEFT JOIN vendor_web_sessions ws ON ws.org_id = ps.org_id
		       AND ws.session_key = COALESCE(NULLIF(ps.login_session_id, ''), ps.id::text)
		 WHERE ps.org_id = $1 AND COALESCE(ps.revoked, false) = false AND ps.expires_at > NOW()
		   AND (COALESCE(r.idle_timeout, 900) <= 0
		        OR ps.last_active_at > NOW() - make_interval(secs => COALESCE(r.idle_timeout, 900) + 60))
		   AND u.user_type = 'external'
		   AND ($2 = '' OR u.sponsor_user_id = NULLIF($2, '')::uuid)
		   AND ($3 = '' OR COALESCE(NULLIF(ps.login_session_id, ''), ps.id::text) = $3)
		 GROUP BY 1, u.id, u.email, u.username
		 ORDER BY MAX(ps.last_active_at) DESC
		 LIMIT 100`, orgID, sponsorID, key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sessions := []VendorWebSession{}
	byKey := map[string]int{}
	keys := []string{}
	for rows.Next() {
		ws := VendorWebSession{Requests: []VendorWebRequest{}}
		if err := rows.Scan(&ws.ID, &ws.loginSessionID, &ws.UserID, &ws.User, &ws.ClientIP,
			&ws.StartedAt, &ws.LastActiveAt, &ws.SponsorNotifiedAt); err != nil {
			return nil, err
		}
		// Ending a session by its key stays possible, to finish an end that
		// failed after the marker was written.
		if key == "" && s.signInEnded(ctx, ws.loginSessionID) {
			continue
		}
		byKey[ws.ID] = len(sessions)
		keys = append(keys, ws.ID)
		sessions = append(sessions, ws)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(sessions) == 0 {
		return sessions, nil
	}
	reqs, err := s.db.Pool.Query(ctx, `
		SELECT k.key, r.requested_at, r.method, r.path, r.status, r.application, r.client_ip
		  FROM unnest($2::text[]) AS k(key)
		 CROSS JOIN LATERAL (
			SELECT * FROM vendor_web_requests q
			 WHERE q.org_id = $1 AND q.session_key = k.key
			 ORDER BY q.seq DESC LIMIT $3) r
		 ORDER BY r.seq DESC`, orgID, keys, journalShown)
	if err != nil {
		return nil, err
	}
	defer reqs.Close()
	for reqs.Next() {
		var k string
		var r VendorWebRequest
		if err := reqs.Scan(&k, &r.At, &r.Method, &r.Path, &r.Status, &r.Application, &r.ClientIP); err != nil {
			return nil, err
		}
		i := byKey[k]
		sessions[i].Requests = append(sessions[i].Requests, r)
	}
	return sessions, reqs.Err()
}

// signInEnded reports whether the marker that has the proxy refuse a login
// session is set. One that cannot be read leaves the session listed.
func (s *Service) signInEnded(ctx context.Context, loginSessionID string) bool {
	if loginSessionID == "" || s.redis == nil || s.redis.Client == nil {
		return false
	}
	ended, err := revocation.IsSessionRevoked(ctx, s.redis.RevocationDB(), loginSessionID)
	if err != nil {
		s.logger.Warn("whether a listed web session was ended could not be read", zap.Error(err))
	}
	return ended && err == nil
}

// handleSponsorListWebSessions — GET /sponsored/web-sessions: the live web
// sessions of the external users the caller sponsors. Empty for anyone who
// sponsors no one.
func (s *Service) handleSponsorListWebSessions(c *gin.Context) {
	s.listVendorWebSessions(c, false)
}

// handleListVendorWebSessions — GET /vendor-web-sessions (administrators):
// every external user's live web sessions in the organization.
func (s *Service) handleListVendorWebSessions(c *gin.Context) {
	s.listVendorWebSessions(c, true)
}

// handleSponsorEndWebSession — POST /sponsored/web-sessions/:id/end.
func (s *Service) handleSponsorEndWebSession(c *gin.Context) {
	s.endVendorWebSessionFor(c, false)
}

// handleEndVendorWebSession — POST /vendor-web-sessions/:id/end
// (administrators).
func (s *Service) handleEndVendorWebSession(c *gin.Context) {
	s.endVendorWebSessionFor(c, true)
}

// webSessionScope answers whose sessions the caller reaches: the
// organization's, and for a sponsor only their own external users'. Reports
// false once it has answered.
func (s *Service) webSessionScope(c *gin.Context, asAdmin bool) (orgID, sponsorID string, ok bool) {
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return "", "", false
	}
	if asAdmin {
		return org.ID, "", true
	}
	// An empty sponsor means everyone to the query, so a caller with no id
	// sponsors no one.
	if sponsorID = c.GetString("user_id"); sponsorID == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "a signed-in user is required"})
		return "", "", false
	}
	return org.ID, sponsorID, true
}

func (s *Service) listVendorWebSessions(c *gin.Context, asAdmin bool) {
	orgID, sponsorID, ok := s.webSessionScope(c, asAdmin)
	if !ok {
		return
	}
	sessions, err := s.vendorWebSessions(c.Request.Context(), orgID, sponsorID, "")
	if err != nil {
		s.logger.Error("the vendor web sessions could not be listed", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list sessions"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"sessions":       sessions,
		"retention_days": s.config.VendorWebJournalRetentionDays,
		"requests_kept":  journalKeep,
	})
}

func (s *Service) endVendorWebSessionFor(c *gin.Context, asAdmin bool) {
	orgID, sponsorID, ok := s.webSessionScope(c, asAdmin)
	if !ok {
		return
	}
	ctx := c.Request.Context()
	var found []VendorWebSession
	if key := c.Param("id"); key != "" {
		var err error
		if found, err = s.vendorWebSessions(ctx, orgID, sponsorID, key); err != nil {
			s.logger.Error("a vendor web session could not be read", zap.Error(err))
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to load the session"})
			return
		}
	}
	if len(found) != 1 {
		c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
		return
	}
	ws := found[0]
	if err := s.endWebSignIn(ctx, orgID, ws); err != nil {
		s.logger.Error("a vendor web session was not ended",
			logsafe.String("session_id", ws.ID), zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "the session could not be ended; try again", "code": "session_not_ended"})
		return
	}
	reason := sessionEndSponsor
	if asAdmin {
		reason = "admin_ended"
	}
	s.logAuditEvent(c, "web_session.ended", ws.ID, "vendor_web_session", map[string]interface{}{
		"session_id": ws.ID, "user_id": ws.UserID, "reason": reason,
	})
	c.JSON(http.StatusOK, gin.H{"session_id": ws.ID, "ended": true})
}

// endWebSignIn ends the sign-in behind a web session. The marker the proxy
// reads on every request is written first, then what could sign in again or
// refresh, then the proxy sessions and their open connections. A sign-in that
// named no login session cannot be told apart from the user's others, so all
// of them end.
func (s *Service) endWebSignIn(ctx context.Context, orgID string, ws VendorWebSession) error {
	if s.redis == nil || s.redis.Client == nil {
		return fmt.Errorf("the session store is not configured")
	}
	rdb := s.redis.RevocationDB()
	login := ws.loginSessionID
	if login != "" {
		if err := rdb.Set(ctx, "revoked_session:"+login, "1", killSwitchRedisMarkerTTL).Err(); err != nil {
			return fmt.Errorf("mark the login session ended: %w", err)
		}
		if err := sessionend.ForSession(ctx, s.db.Pool, orgID, login); err != nil {
			s.logger.Warn("an ended session's applications were not queued for sign-out", zap.Error(err))
		}
		if _, err := sessionend.RevokeRefreshTokens(ctx, s.db.Pool, orgID, []string{login}); err != nil {
			return fmt.Errorf("revoke the session's refresh tokens: %w", err)
		}
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE sessions SET revoked = true, revoked_at = NOW() WHERE id::text = $1 AND user_id = $2 AND org_id = $3`,
			login, ws.UserID, orgID); err != nil {
			return fmt.Errorf("end the login session: %w", err)
		}
	} else {
		if err := revocation.RevokeUserTokens(ctx, rdb, ws.UserID); err != nil {
			return fmt.Errorf("revoke the user's tokens: %w", err)
		}
		if err := sessionend.ForUser(ctx, s.db.Pool, orgID, ws.UserID); err != nil {
			s.logger.Warn("an ended session's applications were not queued for sign-out", zap.Error(err))
		}
		if _, err := sessionend.RevokeUserRefreshTokens(ctx, s.db.Pool, orgID, ws.UserID, ""); err != nil {
			return fmt.Errorf("revoke the user's refresh tokens: %w", err)
		}
		if _, err := s.db.Pool.Exec(ctx,
			`UPDATE sessions SET revoked = true, revoked_at = NOW() WHERE user_id = $1 AND org_id = $2`,
			ws.UserID, orgID); err != nil {
			return fmt.Errorf("end the user's login sessions: %w", err)
		}
	}

	rows, err := s.db.Pool.Query(ctx, `
		UPDATE proxy_sessions SET revoked = true
		 WHERE org_id = $1 AND user_id = $2 AND ($3 = '' OR login_session_id = $3)
		 RETURNING id::text, session_token`, orgID, ws.UserID, login)
	if err != nil {
		return fmt.Errorf("revoke the proxy sessions: %w", err)
	}
	ids, hashes := []string{}, []string{}
	for rows.Next() {
		var id, hash string
		if err := rows.Scan(&id, &hash); err != nil {
			rows.Close()
			return fmt.Errorf("revoke the proxy sessions: %w", err)
		}
		ids, hashes = append(ids, id), append(hashes, hash)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("revoke the proxy sessions: %w", err)
	}
	for _, hash := range hashes {
		// The marker refuses the session even if the blob stays.
		if err := s.redis.Client.Del(ctx, "proxy_session:"+hash).Err(); err != nil {
			if login == "" {
				break // the user's revocation mark refuses it too
			}
			s.logger.Warn("an ended proxy session stays in the session store until it expires", zap.Error(err))
		}
	}
	if login != "" {
		s.signalSessionCut(ctx, login)
	}
	for _, id := range ids {
		s.signalSessionCut(ctx, id)
	}
	return nil
}
