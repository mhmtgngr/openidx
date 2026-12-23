package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func csrfProbe(t *testing.T, cfg CSRFConfig, method string, withCookie bool, origin, referer string) (reached bool, status int) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Any("/c", CSRFProtection(cfg, zap.NewNop()), func(c *gin.Context) {
		reached = true
		c.Status(http.StatusOK)
	})
	req := httptest.NewRequest(method, "/c", nil)
	if withCookie {
		req.AddCookie(&http.Cookie{Name: "_openidx_proxy_session", Value: "sess"})
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return reached, w.Code
}

// TestCSRFProtection exercises the wired CSRF middleware (access-service, cookie
// proxy sessions): it must enforce Origin/Referer only for cookie-authenticated
// state-changing requests, and allow everything else through.
func TestCSRFProtection(t *testing.T) {
	on := CSRFConfig{Enabled: true, TrustedDomain: "example.com"}

	cases := []struct {
		name    string
		cfg     CSRFConfig
		method  string
		cookie  bool
		origin  string
		referer string
		wantOK  bool // true = allowed (handler reached, 200); false = 403 blocked
	}{
		{"disabled passes through", CSRFConfig{Enabled: false}, "POST", true, "https://evil.com", "", true},
		{"safe GET not checked", on, "GET", true, "https://evil.com", "", true},
		{"POST no session cookie (bearer client)", on, "POST", false, "https://evil.com", "", true},
		{"POST cookie + matching Origin", on, "POST", true, "https://app.example.com", "", true},
		{"POST cookie + cross-origin Origin", on, "POST", true, "https://evil.com", "", false},
		{"POST cookie + no Origin + matching Referer", on, "POST", true, "", "https://app.example.com/x", true},
		{"POST cookie + no Origin + cross Referer", on, "POST", true, "", "https://evil.com/x", false},
		{"POST cookie + no Origin/Referer", on, "POST", true, "", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reached, status := csrfProbe(t, tc.cfg, tc.method, tc.cookie, tc.origin, tc.referer)
			if tc.wantOK && (!reached || status != http.StatusOK) {
				t.Errorf("%s: want allowed (200), got reached=%v status=%d", tc.name, reached, status)
			}
			if !tc.wantOK && (reached || status != http.StatusForbidden) {
				t.Errorf("%s: want blocked (403), got reached=%v status=%d", tc.name, reached, status)
			}
		})
	}
}

// csrfRequest sends one cookie-carrying request to the wired middleware as a
// browser addressing host, with the given headers. It reports whether the
// handler was reached and the status the middleware left.
func csrfRequest(t *testing.T, cfg CSRFConfig, method, host string, header http.Header) (reached bool, status int) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Any("/c", CSRFProtection(cfg, zap.NewNop()), func(c *gin.Context) {
		reached = true
		c.Status(http.StatusOK)
	})
	req := httptest.NewRequest(method, "/c", nil)
	req.Host = host
	req.AddCookie(&http.Cookie{Name: "_openidx_proxy_session", Value: "sess"})
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return reached, w.Code
}

// csrfWant asserts one csrfRequest outcome: allowed means the handler was
// reached and answered 200; refused means it was not reached and 403.
func csrfWant(t *testing.T, cfg CSRFConfig, method, host string, header http.Header, allowed bool) {
	t.Helper()
	reached, status := csrfRequest(t, cfg, method, host, header)
	if allowed && (!reached || status != http.StatusOK) {
		t.Errorf("want allowed (200), got reached=%v status=%d", reached, status)
	}
	if !allowed && (reached || status != http.StatusForbidden) {
		t.Errorf("want refused (403), got reached=%v status=%d", reached, status)
	}
}

// hdr builds an http.Header from name, value pairs.
func hdr(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

// TestCSRFOwnOriginWithNothingConfigured: with no trusted domain configured, a
// cookie-carrying write is accepted from the request's own host and refused
// from every other origin, including null and an empty Host.
func TestCSRFOwnOriginWithNothingConfigured(t *testing.T) {
	cfg := CSRFConfig{Enabled: true}
	cases := []struct {
		name    string
		method  string
		host    string
		header  http.Header
		allowed bool
	}{
		{"own host", "POST", "app.example.com", hdr("Origin", "https://app.example.com"), true},
		{"own host, edge dropped the port", "POST", "app.example.com", hdr("Origin", "https://app.example.com:8443"), true},
		{"own host, port kept", "POST", "app.example.com:8088", hdr("Origin", "http://app.example.com:8088"), true},
		{"case and trailing dot", "POST", "App.Example.COM.", hdr("Origin", "https://app.example.com"), true},
		{"IPv6 literal", "POST", "[::1]:8007", hdr("Origin", "http://[::1]:3000"), true},
		{"own host by Referer", "POST", "app.example.com", hdr("Referer", "https://app.example.com/x"), true},
		{"PUT from own host", "PUT", "app.example.com", hdr("Origin", "https://app.example.com"), true},
		{"PATCH from own host", "PATCH", "app.example.com", hdr("Origin", "https://app.example.com"), true},
		{"DELETE from own host", "DELETE", "app.example.com", hdr("Origin", "https://app.example.com"), true},

		{"sibling", "POST", "app.example.com", hdr("Origin", "https://evil.example.com"), false},
		{"parent", "POST", "app.example.com", hdr("Origin", "https://example.com"), false},
		{"child", "POST", "app.example.com", hdr("Origin", "https://x.app.example.com"), false},
		{"look-alike", "POST", "app.example.com", hdr("Origin", "https://app.example.com.evil.test"), false},
		{"unrelated", "POST", "app.example.com", hdr("Origin", "https://evil.test"), false},
		{"null", "POST", "app.example.com", hdr("Origin", "null"), false},
		{"malformed", "POST", "app.example.com", hdr("Origin", "://x"), false},
		{"sibling by Referer", "POST", "app.example.com", hdr("Referer", "https://evil.example.com/x"), false},
		{"PUT from sibling", "PUT", "app.example.com", hdr("Origin", "https://evil.example.com"), false},
		{"PATCH from sibling", "PATCH", "app.example.com", hdr("Origin", "https://evil.example.com"), false},
		{"DELETE from sibling", "DELETE", "app.example.com", hdr("Origin", "https://evil.example.com"), false},
		{"empty Host", "POST", "", hdr("Origin", "https://app.example.com"), false},
		{"forwarded host names the attacker", "POST", "app.example.com",
			hdr("Origin", "https://evil.example.com", "X-Forwarded-Host", "evil.example.com"), false},
		{"Forwarded and X-Original-Host name the attacker", "POST", "app.example.com",
			hdr("Origin", "https://evil.example.com", "Forwarded", "host=evil.example.com", "X-Original-Host", "evil.example.com"), false},
		{"forwarded host names the victim, Host is the attacker's", "POST", "evil.example.com",
			hdr("Origin", "https://app.example.com", "X-Forwarded-Host", "app.example.com"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csrfWant(t, cfg, tc.method, tc.host, tc.header, tc.allowed)
		})
	}
}

// TestCSRFFetchMetadataSameOrigin: a browser that states Sec-Fetch-Site
// same-origin is admitted whatever Origin says; any other value is judged on
// Origin alone, and a value that is not exactly same-origin does not admit.
func TestCSRFFetchMetadataSameOrigin(t *testing.T) {
	cfg := CSRFConfig{Enabled: true}
	cases := []struct {
		name    string
		host    string
		header  http.Header
		allowed bool
	}{
		{"browser says same-origin, origin is null", "app.example.com",
			hdr("Sec-Fetch-Site", "same-origin", "Origin", "null"), true},
		{"browser says same-origin, no Origin or Referer", "app.example.com",
			hdr("Sec-Fetch-Site", "same-origin"), true},
		{"browser says same-origin behind a Host-rewriting edge", "access-service:8007",
			hdr("Sec-Fetch-Site", "same-origin", "Origin", "https://app.example.com"), true},
		{"same-site sibling", "app.example.com",
			hdr("Sec-Fetch-Site", "same-site", "Origin", "https://evil.example.com"), false},
		{"cross-site", "app.example.com",
			hdr("Sec-Fetch-Site", "cross-site", "Origin", "https://evil.test"), false},
		{"none does not admit by itself", "app.example.com",
			hdr("Sec-Fetch-Site", "none", "Origin", "https://evil.example.com"), false},
		{"another spelling does not admit", "app.example.com",
			hdr("Sec-Fetch-Site", "SAME-ORIGIN", "Origin", "https://evil.example.com"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csrfWant(t, cfg, "POST", tc.host, tc.header, tc.allowed)
		})
	}
}

// TestCSRFTrustedDomainAddsToOwnOrigin: with a trusted domain configured, the
// request's own host is still accepted and the trusted domain adds to it; a
// sibling of either is refused.
func TestCSRFTrustedDomainAddsToOwnOrigin(t *testing.T) {
	cfg := CSRFConfig{Enabled: true, TrustedDomain: "sso.example.com"}
	const host = "app.other.test"
	cases := []struct {
		name    string
		header  http.Header
		allowed bool
	}{
		{"own host outside the trusted domain", hdr("Origin", "https://app.other.test"), true},
		{"the configured host", hdr("Origin", "https://sso.example.com"), true},
		{"a host under it", hdr("Origin", "https://eu.sso.example.com"), true},
		{"its sibling", hdr("Origin", "https://evil.example.com"), false},
		{"null", hdr("Origin", "null"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			csrfWant(t, cfg, "POST", host, tc.header, tc.allowed)
		})
	}
}
