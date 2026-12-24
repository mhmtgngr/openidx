package oauth

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/middleware"
)

// Only access-service's own code exchange matches: the token is needed, and it
// opens the token endpoint alone, not the login endpoint where passwords are
// tried.
func TestOnlyTheProxysCodeExchangeIsTrusted(t *testing.T) {
	for _, tc := range []struct {
		name, configured, presented, method, path string
		want                                      bool
	}{
		{"the exchange", "s", "s", "POST", "/oauth/token", true},
		{"no token presented", "s", "", "POST", "/oauth/token", false},
		{"a wrong token", "s", "x", "POST", "/oauth/token", false},
		{"no token configured", "", "", "POST", "/oauth/token", false},
		{"the login endpoint", "s", "s", "POST", "/oauth/login", false},
		{"the second factor", "s", "s", "POST", "/oauth/mfa-verify", false},
		{"another method", "s", "s", "GET", "/oauth/token", false},
	} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(tc.method, tc.path, nil)
		c.Request.Header.Set(middleware.InternalTokenHeader, tc.presented)
		if got := IsProxyCodeExchange(tc.configured)(c); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
