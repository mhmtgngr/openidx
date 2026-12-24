package oauth

import (
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/config"
)

func TestTheConsoleRefreshCookieIsSecureWhereverItCanBe(t *testing.T) {
	for _, tc := range []struct {
		issuer, env string
		secure      bool
	}{
		{"https://id.example.com", "development", true},
		{"HTTPS://id.example.com", "production", true},
		{"http://id.example.com", "production", true},
		{"http://localhost:8006", "development", false},
	} {
		s := &Service{issuer: tc.issuer, config: &config.Config{Environment: tc.env}}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		s.setConsoleRefreshCookie(c, "v", 60)
		got := w.Result().Cookies()[0]
		name := "openidx_console_refresh"
		if tc.secure {
			name = "__Host-" + name
		}
		if got.Secure != tc.secure || got.Name != name || !got.HttpOnly {
			t.Errorf("%s in %s: %s secure=%v httponly=%v, want %s secure=%v", tc.issuer, tc.env, got.Name, got.Secure, got.HttpOnly, name, tc.secure)
		}
	}
}
