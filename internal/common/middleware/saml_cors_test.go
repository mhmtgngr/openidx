package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// A SAML message posted by a service provider's page reaches the endpoint,
// without any grant to a script; everything else from an unknown origin is
// refused as before.
func TestASAMLPostFromAnotherSiteIsNotACORSRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(OAuthCORSWithConsole("https://console.example.test", true, "https://console.example.test"))
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	for _, p := range []string{"/saml/idp/sso", "/saml/idp/slo", "/api/v1/saml/service-providers"} {
		r.POST(p, ok)
	}
	r.DELETE("/saml/idp/sso", ok)
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodPost, "/saml/idp/sso", http.StatusOK},
		{http.MethodPost, "/saml/idp/slo", http.StatusOK},
		{http.MethodDelete, "/saml/idp/sso", http.StatusForbidden},
		{http.MethodPost, "/api/v1/saml/service-providers", http.StatusForbidden},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("Origin", "https://sp.example.test")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s %s: %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("%s %s: granted %q", tc.method, tc.path, got)
		}
	}
}
