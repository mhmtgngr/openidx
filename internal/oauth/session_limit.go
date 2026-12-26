package oauth

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// THE CONCURRENT-SESSION LIMIT HOLDS HOWEVER A PERSON SIGNS IN.
//
// Only a sign-in with a password and nothing else asked for it. A second
// factor, a passkey, a QR code, a sign-in link, a social or enterprise provider
// and an enrolment during sign-in each created their session without asking, so
// the limit did not bind exactly the accounts with a second factor.
//
// Every path that creates a session at the end of a sign-in now calls
// sessionLimitStops (an API answer) or sessionLimitRedirects (a browser
// redirect) first; TestEverySignInAsksForTheSessionLimit holds them to it.

// What a finished sign-in is, kept with the pending request while the person
// chooses a session to end. The authorization request never carries these
// names: its stored parameters are the ones the authorize handlers write.
const (
	pendingUserID         = "user_id"
	pendingAuthMethods    = "pending_auth_methods"
	pendingSessionIdP     = "pending_session_idp"
	pendingTrustedBrowser = "pending_trusted_browser"
	pendingBackupCodes    = "pending_backup_codes"
)

const errSessionLimit = "concurrent_session_limit"

// finishedSignIn is what a completed sign-in proved, for the session that is
// created once there is room for it.
type finishedSignIn struct {
	methods        []string
	idp            string
	trustedBrowser string
	backupCodes    []string
}

// checkSessionLimit applies the session policy to a finished sign-in. A zero
// status means the session may be created. Otherwise body is the answer: a
// refusal, or the sessions to choose from together with the login_session that
// POST /oauth/force-login takes.
func (s *Service) checkSessionLimit(c *gin.Context, userID string, oauthParams map[string]string, done finishedSignIn) (int, gin.H) {
	ctx := c.Request.Context()

	// Signing in again where the person is signed in already, a step-up above
	// all, takes no new place.
	if token, err := c.Cookie(s.ssoCookieName()); err == nil {
		if cur, ok, rerr := s.resolveBrowserSession(ctx, token); rerr == nil && ok && cur.UserID == userID {
			return 0, nil
		}
	}

	action, sessions, err := s.checkConcurrentSessions(ctx, userID, oauthParams["client_id"])
	switch action {
	case "denied":
		s.logAuditEvent(ctx, "authentication", "security", "session_limit", "failure",
			userID, c.ClientIP(), userID, "user", map[string]interface{}{"client_id": oauthParams["client_id"]})
		return http.StatusForbidden, gin.H{
			"error":             errSessionLimit,
			"error_description": "Maximum number of concurrent sessions reached.",
		}
	case "prompt_user":
		login, perr := s.holdSignIn(ctx, "login_session:", userID, oauthParams, done)
		if perr != nil {
			s.logger.Error("the sign-in could not be kept while a session is chosen", zap.Error(perr))
			return http.StatusServiceUnavailable, gin.H{
				"error":             ErrorTemporarilyUnavailable,
				"error_description": "The sign-in could not be completed. Try again in a moment.",
			}
		}
		return http.StatusOK, gin.H{
			"concurrent_limit_reached": true,
			"active_sessions":          sessions,
			"login_session":            login,
		}
	}
	if err != nil {
		s.logger.Warn("the concurrent-session limit could not be checked", zap.String("user_id", userID), zap.Error(err))
	}
	return 0, nil
}

// sessionLimitStops answers an API sign-in the limit stops. It returns true
// when it has written the response.
func (s *Service) sessionLimitStops(c *gin.Context, userID string, oauthParams map[string]string, done finishedSignIn) bool {
	// A password that must be changed is changed first (password_change.go).
	if s.passwordChangeStops(c, userID, oauthParams, done) {
		return true
	}
	status, body := s.checkSessionLimit(c, userID, oauthParams, done)
	if status == 0 {
		return false
	}
	c.JSON(status, body)
	return true
}

// sessionLimitRedirects is sessionLimitStops for a sign-in that ends in a
// redirect. The login page shows the refusal, or reads the sessions to choose
// from with GET /oauth/session-limit.
func (s *Service) sessionLimitRedirects(c *gin.Context, userID string, oauthParams map[string]string, done finishedSignIn) bool {
	status, body := s.checkSessionLimit(c, userID, oauthParams, done)
	switch status {
	case 0:
		return false
	case http.StatusOK:
		login, _ := body["login_session"].(string)
		c.Redirect(http.StatusFound, "/login?"+url.Values{"session_limit": {login}}.Encode())
	case http.StatusForbidden:
		ssoRefuse(c, errSessionLimit, "")
	default:
		ssoRefuse(c, externalErrUnavailable, "")
	}
	return true
}

// holdSignIn keeps a finished sign-in for the five minutes the person has to
// answer what is still asked, and returns the token that names it under prefix.
func (s *Service) holdSignIn(ctx context.Context, prefix, userID string, oauthParams map[string]string, done finishedSignIn) (string, error) {
	held := maps.Clone(oauthParams)
	if held == nil {
		held = map[string]string{}
	}
	delete(held, "session_id")
	held[pendingUserID] = userID
	held[pendingAuthMethods] = strings.Join(done.methods, " ")
	held[pendingSessionIdP] = done.idp
	held[pendingTrustedBrowser] = done.trustedBrowser
	held[pendingBackupCodes] = strings.Join(done.backupCodes, " ")
	raw, err := json.Marshal(held)
	if err != nil {
		return "", err
	}
	login := GenerateRandomToken(32)
	if err := s.redis.Client.Set(ctx, prefix+login, string(raw), 5*time.Minute).Err(); err != nil {
		return "", err
	}
	return login, nil
}

// releaseSignIn takes what holdSignIn added back out of the parameters.
func releaseSignIn(oauthParams map[string]string) finishedSignIn {
	done := finishedSignIn{
		methods:        strings.Fields(oauthParams[pendingAuthMethods]),
		idp:            oauthParams[pendingSessionIdP],
		trustedBrowser: oauthParams[pendingTrustedBrowser],
		backupCodes:    strings.Fields(oauthParams[pendingBackupCodes]),
	}
	for _, k := range []string{pendingUserID, pendingAuthMethods, pendingSessionIdP, pendingTrustedBrowser, pendingBackupCodes,
		paramFirstFactor, "idp"} {
		delete(oauthParams, k)
	}
	return done
}

// handleSessionLimit is GET /oauth/session-limit: the sessions a held sign-in
// may end. Only a sign-in that is finished but for the limit has them, and its
// login_session is known only to the browser that finished it.
func (s *Service) handleSessionLimit(c *gin.Context) {
	ctx := c.Request.Context()
	raw, err := s.redis.Client.Get(ctx, "login_session:"+c.Query("login_session")).Result()
	var held map[string]string
	if err != nil || json.Unmarshal([]byte(raw), &held) != nil || held[pendingUserID] == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "login_session_expired", "error_description": "Login session has expired. Please sign in again."})
		return
	}
	sessions, err := s.activeSessions(ctx, held[pendingUserID])
	if err != nil {
		writeServerOrUnavailable(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"concurrent_limit_reached": true, "active_sessions": sessions, "login_session": c.Query("login_session")})
}

// activeSessions lists a user's live sessions, for the person to choose from.
func (s *Service) activeSessions(ctx context.Context, userID string) ([]map[string]interface{}, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, COALESCE(ip_address, ''), COALESCE(user_agent, ''), started_at, last_seen_at
		FROM sessions
		WHERE user_id = $1 AND org_id = $2 AND (revoked IS NULL OR revoked = false) AND expires_at > NOW()
		ORDER BY last_seen_at DESC
	`, userID, org.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sessions := []map[string]interface{}{}
	for rows.Next() {
		var id, ip, ua string
		var startedAt, lastSeen time.Time
		if err := rows.Scan(&id, &ip, &ua, &startedAt, &lastSeen); err != nil {
			return nil, err
		}
		sessions = append(sessions, map[string]interface{}{
			"id": id, "ip_address": ip, "user_agent": ua, "started_at": startedAt, "last_seen_at": lastSeen,
		})
	}
	return sessions, rows.Err()
}

// retireOldestSessions ends the n sessions of a user that started first,
// browser sessions before native ones.
func (s *Service) retireOldestSessions(ctx context.Context, userID, orgID string, n int) error {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT s.id FROM sessions s
		WHERE s.user_id = $1 AND s.org_id = $2 AND (s.revoked IS NULL OR s.revoked = false) AND s.expires_at > NOW()
		ORDER BY `+nativeClientSQL+` ASC, s.started_at ASC LIMIT $3
	`, userID, orgID, n)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := s.revokeSessionWithRedis(ctx, id); err != nil {
			return fmt.Errorf("end session: %w", err)
		}
	}
	return nil
}
