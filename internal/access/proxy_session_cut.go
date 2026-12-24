package access

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/revocation"
)

// cookieSession returns the live proxy session the request's cookie names, for a
// request addressed to host. handled is true when the cookie has already decided
// the request: the caller answers nothing more and forwards nothing.
//
// Every path that reads a proxy session comes through here, so the user's
// revocation mark, and the marker of the login session it was signed in from,
// are read on every cookie request:
//   - no cookie: (nil, false), and the caller goes on to its sign-in redirect;
//   - the session store cannot be read, or the mark cannot be: 503, the cookie kept;
//   - the mark reaches the session, or its login session was ended: 401, the
//     session ended, the cookie cleared;
//   - the cookie names no live session: the cookie is cleared, and the answer is
//     401 when the user is cut (dead cookie below), otherwise the sign-in redirect.
func (s *Service) cookieSession(c *gin.Context, host string) (session *ProxySession, handled bool) {
	cookie, err := s.proxyCookie(c)
	if err != nil || cookie == "" {
		return nil, false
	}
	session, err = s.getSessionFromRequest(c, host)
	if err != nil {
		s.logger.Error("a proxy session could not be read; the request is refused, not forwarded", zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access could not be verified"})
		return nil, true
	}
	if session == nil {
		return nil, s.refuseDeadCookie(c, cookie)
	}
	cut, err := revocation.IsUserCutOff(c.Request.Context(), s.redis.RevocationDB(), session.UserID, session.since)
	if err != nil {
		s.logger.Error("the revocation mark for a proxy session could not be read; the request is refused, not forwarded",
			logsafe.String("session_id", session.ID), zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access could not be verified"})
		return nil, true
	}
	if !cut && session.loginSessionID != "" {
		cut, err = revocation.IsSessionRevoked(c.Request.Context(), s.redis.RevocationDB(), session.loginSessionID)
		if err != nil {
			s.logger.Error("the revocation marker of a proxy session's login session could not be read; the request is refused, not forwarded",
				logsafe.String("session_id", session.ID), zap.Error(err))
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access could not be verified"})
			return nil, true
		}
	}
	if cut {
		s.cutProxySession(c, session, cookie)
		s.refuse(c, http.StatusUnauthorized, refusedSessionEnded, gin.H{"error": "access revoked"})
		return nil, true
	}
	return session, false
}

// refuseDeadCookie answers a cookie whose session the store no longer holds: it
// was ended, expired, or is for another host. The row the cookie's hash names is
// read once, and when the user's mark reaches the session it dates from, the
// answer is 401; otherwise the cookie is cleared and the caller sends the browser
// to sign in. A mark that cannot be read is 503 and the cookie is kept, so the
// person can try again once the mark can be read.
func (s *Service) refuseDeadCookie(c *gin.Context, cookie string) (handled bool) {
	if s.db == nil || s.db.Pool == nil {
		s.clearProxySessionCookie(c)
		return false
	}
	ctx := c.Request.Context()
	var userID string
	var startedAt *time.Time
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore proxy data-plane; the cookie's row is found by its globally unique session_token hash, before the request's organization is resolved for it
		"SELECT user_id::text, started_at FROM proxy_sessions WHERE session_token = $1", hashToken(cookie)).Scan(&userID, &startedAt)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			s.logger.Error("a dead proxy cookie's session could not be looked up; it is refused as signed out", zap.Error(err))
		}
		s.clearProxySessionCookie(c)
		return false
	}
	var since revocation.IssuedAt
	if startedAt != nil {
		since = revocation.IssuedAt{Seconds: startedAt.Unix(), GrantedMicros: startedAt.UnixMicro()}
	}
	cut, err := revocation.IsUserCutOff(ctx, s.redis.RevocationDB(), userID, since)
	if err != nil {
		s.logger.Error("the revocation mark for a dead proxy cookie could not be read; the request is refused, not forwarded",
			zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access could not be verified"})
		return true
	}
	s.clearProxySessionCookie(c)
	if cut {
		s.refuse(c, http.StatusUnauthorized, refusedSessionEnded, gin.H{"error": "access revoked"})
		return true
	}
	return false
}

// cutProxySession ends a session a revocation reaches: the blob is deleted,
// the row is marked revoked, and the cookie is cleared. The mark refuses the
// session even when the delete fails, and the next request tries the delete
// again, so a failure here is logged and the answer is still 401.
func (s *Service) cutProxySession(c *gin.Context, session *ProxySession, cookie string) {
	ctx := c.Request.Context()
	if err := s.redis.Client.Del(ctx, "proxy_session:"+hashToken(cookie)).Err(); err != nil {
		s.logger.Error("a cut proxy session could not be removed from the session store; the revocation mark still refuses it",
			logsafe.String("session_id", session.ID), zap.Error(err))
	}
	if s.db != nil && s.db.Pool != nil {
		if _, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx),
			//orgscope:ignore proxy data-plane; the cut session's row is found by its globally unique session_token hash, before the request's organization is resolved for it
			"UPDATE proxy_sessions SET revoked=true WHERE session_token=$1", hashToken(cookie)); err != nil {
			s.logger.Error("a cut proxy session could not be marked revoked",
				logsafe.String("session_id", session.ID), zap.Error(err))
		}
	}
	s.clearProxySessionCookie(c)
	s.logAuditEvent(c, "proxy_session_cut", session.ID, "proxy_session", map[string]interface{}{
		"user_id": session.UserID,
	})
}

// clearProxySessionCookie removes the proxy session cookie from the browser. On
// forward-auth the header reaches the browser: the edge copies Set-Cookie from
// the decide answer.
func (s *Service) clearProxySessionCookie(c *gin.Context) {
	// The Secure flag is computed, not a literal, so the scanner cannot see it;
	// sessionCookieSecure (session_cookie.go) sets it from the request's real
	// transport and is covered by session_cookie_test.go.
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     s.proxyCookieName(c),
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		Secure:   sessionCookieSecure(c, s.config),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}
