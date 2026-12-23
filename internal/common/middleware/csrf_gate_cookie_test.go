package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// The proxy session cookie is renamed on TLS. The origin check looks for it by
// name to decide that a write is a browser's, so it has to know both forms:
// with the old name alone every cross-origin write would pass unexamined.
func TestCSRFSeesTheGateSessionCookieUnderBothNames(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for label, cfg := range map[string]CSRFConfig{
		"default": {Enabled: true},
		"mfa":     MFACSRFConfig(""),
	} {
		for _, name := range []string{"__Host-_openidx_proxy_session", "_openidx_proxy_session"} {
			for origin, want := range map[string]int{
				"https://app.example.test":   http.StatusOK,
				"https://other.example.test": http.StatusForbidden,
			} {
				r := gin.New()
				r.POST("/c", CSRFProtection(cfg, zap.NewNop()), func(c *gin.Context) { c.Status(http.StatusOK) })
				req := httptest.NewRequest(http.MethodPost, "/c", nil)
				req.Host = "app.example.test"
				req.Header.Set("Origin", origin)
				req.AddCookie(&http.Cookie{Name: name, Value: "sess"})
				w := httptest.NewRecorder()
				r.ServeHTTP(w, req)
				if w.Code != want {
					t.Errorf("%s config, cookie %s, Origin %s: %d, want %d", label, name, origin, w.Code, want)
				}
			}
		}
	}
}
