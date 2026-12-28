package middleware

import (
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/common/logsafe"
)

// CSRFConfig configures the CSRF protection middleware
type CSRFConfig struct {
	// Enabled controls whether CSRF protection is active
	Enabled bool
	// TrustedDomain is an additional domain, and every host under it, whose
	// pages may send cookie-authenticated writes. Empty means the request's own
	// host only.
	TrustedDomain string
	// SessionCookieNames is a list of cookie names that indicate a session-based request
	// If any of these cookies are present, CSRF protection is enforced
	SessionCookieNames []string
}

// CSRFProtection validates the origin of state-changing requests that include
// cookie-based session credentials. This prevents cross-site request forgery
// attacks on the access proxy's cookie-authenticated endpoints.
//
// A request is accepted when the browser reports Sec-Fetch-Site: same-origin,
// or when the host name of its Origin (or, without Origin, its Referer) is the
// host the request was addressed to, or is the configured TrustedDomain or a
// host under it. Port and scheme are not compared: the session cookie is
// host-only and the browser sends it to that host on every port.
//
// Requests with only Bearer token authentication (no cookies) are not affected,
// as Bearer tokens are inherently CSRF-safe.
func CSRFProtection(cfg CSRFConfig, logger *zap.Logger) gin.HandlerFunc {
	trusted := strings.TrimSpace(cfg.TrustedDomain)
	return func(c *gin.Context) {
		if !cfg.Enabled {
			c.Next()
			return
		}

		// Only check state-changing methods
		method := c.Request.Method
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			c.Next()
			return
		}

		// Determine which cookie names to check for session-based auth
		sessionCookieNames := cfg.SessionCookieNames
		if len(sessionCookieNames) == 0 {
			// Default to the standard proxy session cookie
			sessionCookieNames = gatecookie.ProxySessionNames()
		}

		// Only enforce when a session cookie is present (browser-based requests)
		hasSessionCookie := false
		for _, cookieName := range sessionCookieNames {
			if _, err := c.Request.Cookie(cookieName); err == nil {
				hasSessionCookie = true
				break
			}
		}

		// Skip CSRF if:
		// 1. No session cookie present (API client using Bearer auth only)
		// 2. Bearer token is present (but also check for session cookie)
		if !hasSessionCookie {
			// No session cookie — this is a non-browser API client using Bearer auth
			c.Next()
			return
		}

		// If both session cookie AND Bearer token are present, we still need CSRF protection
		// because the session cookie could be used for CSRF attacks

		// The request's own host is the one its URL named. A browser takes it
		// from the URL and a page cannot change it. X-Forwarded-Host and
		// Forwarded are not read: any caller can send them.
		ownHost := requestHost(c.Request.Host)

		// A browser that sends Fetch Metadata says for itself whether the request
		// came from the page's own origin. A page cannot set or change a Sec- header.
		if c.GetHeader("Sec-Fetch-Site") == "same-origin" {
			c.Next()
			return
		}

		// Validate Origin header first (preferred)
		origin := c.GetHeader("Origin")
		if origin != "" {
			if isAllowedOrigin(origin, ownHost, trusted) {
				c.Next()
				return
			}
			logger.Warn("CSRF: Origin header rejected",
				logsafe.String("origin", origin),
				logsafe.String("host", c.Request.Host),
				zap.String("trusted_domain", cfg.TrustedDomain))
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "cross-origin request blocked",
			})
			return
		}

		// Fall back to Referer header
		referer := c.GetHeader("Referer")
		if referer != "" {
			if isAllowedReferer(referer, ownHost, trusted) {
				c.Next()
				return
			}
			logger.Warn("CSRF: Referer header rejected",
				logsafe.String("referer", referer),
				logsafe.String("host", c.Request.Host),
				zap.String("trusted_domain", cfg.TrustedDomain))
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error": "cross-origin request blocked",
			})
			return
		}

		// Cookie present but no Origin/Referer — block (suspicious browser request)
		logger.Warn("CSRF: Cookie-authenticated request with no Origin/Referer header",
			logsafe.String("path", logsafe.Path(c.Request.URL.Path)),
			logsafe.String("method", method))
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
			"error": "missing origin header",
		})
	}
}

// isAllowedOrigin reports whether an Origin header names the request's own
// host or, when one is configured, the trusted domain or a host under it.
func isAllowedOrigin(origin, ownHost, trustedDomain string) bool {
	return isAllowedSource(origin, ownHost, trustedDomain)
}

// isAllowedReferer is isAllowedOrigin for a Referer header.
func isAllowedReferer(referer, ownHost, trustedDomain string) bool {
	return isAllowedSource(referer, ownHost, trustedDomain)
}

// isAllowedSource compares the host name of an Origin or Referer value with the
// request's own host and with the trusted domain. A value that names no host
// ("null", or one that does not parse) is refused whatever is configured.
func isAllowedSource(raw, ownHost, trustedDomain string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := hostName(parsed.Hostname())
	if host == "" {
		return false
	}
	if ownHost != "" && host == ownHost {
		return true
	}
	return trustedDomain != "" && matchesDomain(host, trustedDomain)
}

// requestHost is the host a request was addressed to: its Host header
// (":authority" on HTTP/2) without the port, in lower case, without brackets
// around an IPv6 literal. Same shape as access.sessionHost, which this package
// cannot import.
func requestHost(hostport string) string {
	h := strings.TrimSpace(hostport)
	if name, _, err := net.SplitHostPort(h); err == nil {
		h = name
	}
	return hostName(strings.TrimSuffix(strings.TrimPrefix(h, "["), "]"))
}

// hostName normalizes a host name for comparison: lower case, no trailing dot.
func hostName(h string) string {
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// matchesDomain checks if host matches domain or is a subdomain of it
func matchesDomain(host, domain string) bool {
	host = strings.ToLower(host)
	domain = strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// CookieConfig provides secure cookie configuration for session management
type CookieConfig struct {
	Name     string
	Path     string
	Domain   string
	MaxAge   int
	Secure   bool
	HttpOnly bool
	SameSite http.SameSite
}

// DefaultCSRFCookieConfig returns a secure cookie configuration for CSRF tokens
// configured for MFA service sessions with SameSite=Strict
func DefaultCSRFCookieConfig() CookieConfig {
	return CookieConfig{
		Name:     "_openidx_mfa_csrf",
		Path:     "/",
		MaxAge:   3600,  // 1 hour
		Secure:   true,  // Use HTTPS in production
		HttpOnly: false, // CSRF token needs to be accessible by JavaScript
		SameSite: http.SameSiteStrictMode,
	}
}

// SameSiteFromString converts a string to http.SameSite
// Supported values: "default", "none", "lax", "strict"
func SameSiteFromString(sameSite string) http.SameSite {
	switch strings.ToLower(sameSite) {
	case "none":
		return http.SameSiteNoneMode
	case "lax":
		return http.SameSiteLaxMode
	case "strict":
		return http.SameSiteStrictMode
	default:
		return http.SameSiteDefaultMode
	}
}

// MFACSRFConfig returns CSRF configuration specifically for the MFA service
// It includes the MFA session cookie in the list of cookies to check
func MFACSRFConfig(trustedDomain string) CSRFConfig {
	return CSRFConfig{
		Enabled:            true,
		TrustedDomain:      trustedDomain,
		SessionCookieNames: append([]string{"_openidx_mfa_session"}, gatecookie.ProxySessionNames()...),
	}
}
