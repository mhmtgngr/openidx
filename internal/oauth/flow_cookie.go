package oauth

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// A sign-in with another provider leaves this origin and comes back with the
// `state` it was given. Finding the state in Redis says the flow was started
// here, not who started it: someone could start one, stop at the callback
// address, and have another person's browser open it. That browser would be
// signed in to the starter's account, or, for account linking, would attach its
// owner's provider account to the starter's. So the browser that starts a flow
// gets a cookie named after the state, and the callback asks for it.

// flowCookieName names the cookie of one flow; several may run side by side.
func flowCookieName(state string) string {
	sum := sha256.Sum256([]byte(state))
	return "openidx_flow_" + hex.EncodeToString(sum[:12])
}

// bindFlowToBrowser sets the flow's cookie on the browser that starts it.
func (s *Service) bindFlowToBrowser(c *gin.Context, state string, ttl time.Duration) {
	http.SetCookie(c.Writer, s.flowCookie(c, state, "1", int(ttl/time.Second)))
}

// flowStartedHere reports whether this browser started the flow, and clears its
// cookie. The state is not spent on a refusal: it was not this browser's.
func (s *Service) flowStartedHere(c *gin.Context, state string) bool {
	if _, err := c.Request.Cookie(flowCookieName(state)); err != nil {
		s.logger.Warn("refused a sign-in callback in a browser that did not start the sign-in",
			zap.String("client_ip", logsafe.Clean(c.ClientIP())))
		return false
	}
	http.SetCookie(c.Writer, s.flowCookie(c, state, "", -1))
	return true
}

func (s *Service) flowCookie(c *gin.Context, state, value string, maxAge int) *http.Cookie {
	// The Secure flag is computed, not a literal, so the scanner cannot see it.
	// nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	return &http.Cookie{
		Name: flowCookieName(state), Value: value, Path: "/oauth", MaxAge: maxAge,
		Domain:   s.flowCookieDomain(c.Request.Host),
		Secure:   s.consoleCookieSecure(),
		HttpOnly: true,
		// The provider sends the browser back with a top-level GET.
		SameSite: http.SameSiteLaxMode,
	}
}

// flowCookieDomain is empty, a cookie of this host alone, except where each
// tenant has a host of its own: single sign-on starts there and comes back to
// the issuer's.
func (s *Service) flowCookieDomain(requestHost string) string {
	base := strings.ToLower(strings.Trim(s.tenantBaseDomain, ". "))
	issuer, err := url.Parse(s.issuer)
	if base == "" || err != nil || !hostUnder(requestHost, base) || !hostUnder(issuer.Host, base) {
		return ""
	}
	return base
}

func hostUnder(host, base string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(host)
	return host == base || strings.HasSuffix(host, "."+base)
}
