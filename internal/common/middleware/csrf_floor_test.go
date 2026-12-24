package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/gatecookie"
)

// CrossOriginWrite is the refusal CSRFProtection makes, for a caller that has
// already seen the session cookie. The two must not differ: the request barrier
// relies on it to stay no weaker than the middleware while only observing.
func TestCrossOriginWriteAgreesWithTheMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const own = "app.example.test"
	for _, trusted := range []string{"", "trusted.example.net"} {
		engine := gin.New()
		engine.Use(CSRFProtection(CSRFConfig{Enabled: true, TrustedDomain: trusted}, zap.NewNop()))
		engine.Any("/x", func(c *gin.Context) { c.Status(http.StatusOK) })
		refusals, passes := 0, 0
		for _, method := range []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"} {
			for _, site := range []string{"", "same-origin", "same-site", "cross-site", "none"} {
				for _, origin := range []string{"", "null", "https://" + own, "http://" + own + ":81", "https://evil.example.test", "https://a.trusted.example.net"} {
					for _, referer := range []string{"", "https://" + own + "/x", "https://evil.example.test/x"} {
						r := httptest.NewRequest(method, "https://"+own+"/x", nil)
						for k, v := range map[string]string{"Sec-Fetch-Site": site, "Origin": origin, "Referer": referer} {
							if v != "" {
								r.Header.Set(k, v)
							}
						}
						refused, message := CrossOriginWrite(r, trusted)
						r.AddCookie(&http.Cookie{Name: gatecookie.ProxySession(true), Value: "x"})
						w := httptest.NewRecorder()
						engine.ServeHTTP(w, r)
						if refused != (w.Code == http.StatusForbidden) {
							t.Fatalf("%s site=%q origin=%q referer=%q trusted=%q: helper refused=%v, middleware %d",
								method, site, origin, referer, trusted, refused, w.Code)
						}
						if refused {
							refusals++
							if want := `{"error":"` + message + `"}`; w.Body.String() != want {
								t.Fatalf("message %q, middleware says %s", message, w.Body.String())
							}
						} else {
							passes++
						}
					}
				}
			}
		}
		if refusals == 0 || passes == 0 {
			t.Fatalf("trusted=%q: %d refusals, %d passes; both sides must be exercised", trusted, refusals, passes)
		}
	}
}
