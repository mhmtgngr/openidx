package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// openidx_sso carries the __Host- prefix when the issuer is served over TLS,
// and only the prefixed name is read then; without TLS the name stays as it
// was. Both halves are asked of the sign-out, which reads the cookie and needs
// no database for a token Redis has forgotten.
func TestSSOCookieNameFollowsTheIssuersTransport(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct{ issuer, name, other string }{
		{"https://id.example.test", "__Host-openidx_sso", "openidx_sso"},
		{"http://localhost:3000", "openidx_sso", "__Host-openidx_sso"},
	} {
		svc := newLoginUITestService(t, "", ssoTestClient())
		svc.issuer = tc.issuer

		set := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(set)
		c.Request = httptest.NewRequest(http.MethodPost, "/oauth/login", nil)
		svc.setBrowserSessionCookie(c, "22222222-2222-2222-2222-222222222222")
		cookies := set.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != tc.name || !cookies[0].Secure || cookies[0].Path != "/" || cookies[0].Domain != "" {
			t.Fatalf("issuer %s set %v, want one Secure host-only %s", tc.issuer, cookies, tc.name)
		}

		for name, read := range map[string]bool{tc.name: true, tc.other: false} {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			req := httptest.NewRequest(http.MethodGet, "/oauth/logout", nil)
			req.AddCookie(&http.Cookie{Name: name, Value: cookies[0].Value})
			c.Request = req.WithContext(context.Background())
			svc.endBrowserSession(c)
			cleared := false
			for _, ck := range w.Result().Cookies() {
				if ck.Name == tc.name && ck.MaxAge < 0 {
					cleared = true
				}
			}
			if cleared != read {
				t.Errorf("issuer %s, a request carrying %s: cleared=%v, want read=%v", tc.issuer, name, cleared, read)
			}
		}
	}
}
