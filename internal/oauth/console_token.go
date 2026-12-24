package oauth

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/common/logsafe"
)

// THE CONSOLE'S REFRESH TOKEN IS NEVER IN A SCRIPT'S REACH (#965).
//
// The console is a page, so whatever its own script can read, a script somebody
// managed to inject reads too. It exchanges its code and renews its access
// token at /oauth/console/token, which delivers the refresh token as an
// HttpOnly, SameSite=Strict cookie and never in a body. The access token is in
// the body, and the console keeps it in memory.
//
// The cookie makes this endpoint one a browser authenticates by itself, so it
// answers only a request that comes from the console's own origin.
//
// The chain behind the cookie does not rotate. Rotation detects a copy of the
// token being used, and it reads a repeat as theft: a page reloaded while its
// renewal was under way, or two tabs opened together, would end the session.
// The cookie is held like any session cookie instead: bounded by the refresh
// token's lifetime, and dead as soon as its session is.

// consoleClientID is the client the console signs in as.
const consoleClientID = "admin-console"

const consoleExchangeKey = "oauth.console_exchange"

// isConsoleExchange reports whether the grant being handled came in through
// /oauth/console/token.
func isConsoleExchange(c *gin.Context) bool { return c.GetBool(consoleExchangeKey) }

// refreshTokenDue decides whether a code grant issues a refresh token. The
// console always gets one, in its cookie. At the public token endpoint it gets
// none whatever scope it asked for: that one would be in the body.
func refreshTokenDue(c *gin.Context, clientID, scope string) bool {
	if isConsoleExchange(c) {
		return true
	}
	return clientID != consoleClientID && scopeGrants(scope, scopeOfflineAccess)
}

// handleConsoleToken is POST /oauth/console/token: the code and refresh grants
// for the console. It answers 204 when the browser holds no refresh cookie,
// which is how a console that has just loaded learns nobody is signed in.
func (s *Service) handleConsoleToken(c *gin.Context) {
	if !s.fromConsoleOrigin(c) {
		s.logger.Warn("console token request refused: not from the console's origin",
			logsafe.String("origin", c.GetHeader("Origin")))
		c.JSON(http.StatusForbidden, gin.H{"error": "access_denied", "error_description": "cross-origin request blocked"})
		return
	}
	clientID := c.PostForm("client_id")
	client, err := s.GetClient(c.Request.Context(), clientID)
	if err != nil || client.Type != "public" || client.APIAccess == nil || !*client.APIAccess {
		c.JSON(http.StatusBadRequest, gin.H{"error": "unauthorized_client"})
		return
	}
	c.Set(consoleExchangeKey, true)
	switch c.PostForm("grant_type") {
	case "authorization_code":
		s.handleAuthorizationCodeGrant(c)
	case "refresh_token":
		if s.presentedRefreshToken(c) == "" {
			c.Status(http.StatusNoContent)
			return
		}
		c.Writer = &dropCookieOnRefusal{ResponseWriter: c.Writer, drop: func() { s.clearConsoleRefreshCookie(c) }}
		s.handleRefreshTokenGrant(c)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported_grant_type"})
	}
}

// ConsoleOrigin is the origin of the page at loginURL. The console is the
// sign-in page, so OAUTH_LOGIN_URL says where it is served from. It is "" for a
// value that names no origin.
func ConsoleOrigin(loginURL string) string {
	u, err := url.Parse(strings.ToLower(strings.TrimSpace(loginURL)))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// fromConsoleOrigin reports whether a browser says the request came from the
// console: the sign-in page's origin, the issuer's own or a configured one. A
// page can change neither header. A request that names no origin is refused.
func (s *Service) fromConsoleOrigin(c *gin.Context) bool {
	if c.GetHeader("Sec-Fetch-Site") == "same-origin" {
		return true
	}
	origin := strings.ToLower(c.GetHeader("Origin"))
	if origin == "" || origin == "null" {
		return false
	}
	if origin == ConsoleOrigin(s.loginURL()) || origin == ConsoleOrigin(s.issuer) {
		return true
	}
	return s.config != nil && slices.ContainsFunc(s.config.GetCORSOrigins(), func(o string) bool {
		return strings.EqualFold(o, origin)
	})
}

// presentedRefreshToken is the refresh token of the request being handled: the
// cookie's at the console's endpoint, the form's everywhere else.
func (s *Service) presentedRefreshToken(c *gin.Context) string {
	if !isConsoleExchange(c) {
		return c.PostForm("refresh_token")
	}
	return s.consoleRefreshCookie(c)
}

func (s *Service) consoleRefreshCookieName() string {
	return gatecookie.ConsoleRefresh(s.consoleCookieSecure())
}

// consoleCookieSecure decides the cookie's Secure flag and its __Host- name. A
// production install gets both even when its issuer is written with http://,
// which nothing else refuses. The evaluation install serves no TLS, where a
// browser could not keep a Secure cookie.
func (s *Service) consoleCookieSecure() bool {
	return strings.HasPrefix(strings.ToLower(s.issuer), "https://") || (s.config != nil && s.config.IsProduction())
}

func (s *Service) consoleRefreshCookie(c *gin.Context) string {
	v, err := c.Cookie(s.consoleRefreshCookieName())
	if err != nil || !isValidBase64URLToken(v) {
		return ""
	}
	return v
}

func (s *Service) setConsoleRefreshCookie(c *gin.Context, token string, maxAge int) {
	// The Secure flag is computed, not a literal, so the scanner cannot see it.
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(c.Writer, &http.Cookie{
		Name:     s.consoleRefreshCookieName(),
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   s.consoleCookieSecure(),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Service) clearConsoleRefreshCookie(c *gin.Context) { s.setConsoleRefreshCookie(c, "", -1) }

// endConsoleRefresh is the sign-out's half: the token the cookie names is
// revoked and the browser told to drop it.
func (s *Service) endConsoleRefresh(c *gin.Context) {
	token := s.consoleRefreshCookie(c)
	if token == "" {
		return
	}
	s.clearConsoleRefreshCookie(c)
	if s.db == nil {
		return
	}
	if err := s.RevokeRefreshToken(c.Request.Context(), token); err != nil {
		s.logger.Warn("console refresh token not revoked at sign-out", zap.Error(err))
	}
}

// dropCookieOnRefusal clears the cookie when the grant refuses the token it
// holds, so the browser stops presenting it. A 5xx leaves it: the token may be
// good and the server not.
type dropCookieOnRefusal struct {
	gin.ResponseWriter
	drop func()
}

func (w *dropCookieOnRefusal) WriteHeader(code int) {
	if code == http.StatusBadRequest || code == http.StatusUnauthorized {
		w.drop()
	}
	w.ResponseWriter.WriteHeader(code)
}
