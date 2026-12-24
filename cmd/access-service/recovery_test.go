package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A panic on the service's router is logged without the request's credentials:
// gin's debug-mode dump of the request holds no header and no query.
func TestARecoveredPanicOnTheServiceRouterIsLoggedWithoutCredentials(t *testing.T) {
	mode, out := gin.Mode(), gin.DefaultErrorWriter
	gin.SetMode(gin.DebugMode) // the mode in which gin dumps the request
	t.Cleanup(func() { gin.SetMode(mode); gin.DefaultErrorWriter = out })

	secrets := []string{"cookie-secret", "key-secret", "query-secret"}
	for _, ours := range []bool{false, true} {
		var logged bytes.Buffer
		gin.DefaultErrorWriter = &logged // read when the recovery is built
		router := gin.New()
		if ours {
			useRecovery(router)
		} else {
			router.Use(gin.Recovery())
		}
		var seen string
		// A middleware inside, as the access log is: a request that does not
		// panic keeps its headers and query.
		router.Use(func(c *gin.Context) {
			c.Next()
			seen = c.Request.Header.Get("X-Api-Key") + " " + c.Request.URL.RawQuery
		})
		router.GET("/panic", func(*gin.Context) { panic("boom") })
		router.GET("/fine", func(c *gin.Context) { c.Status(http.StatusOK) })
		send := func(path string) int {
			req := httptest.NewRequest(http.MethodGet, path+"?key=query-secret", nil)
			req.Header.Set("Cookie", "s=cookie-secret")
			req.Header.Set("X-Api-Key", "key-secret")
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			return w.Code
		}

		if code := send("/fine"); code != http.StatusOK || seen != "key-secret key=query-secret" {
			t.Fatalf("ours=%v: a request without a panic: %d, the inner middleware saw %q", ours, code, seen)
		}
		if code := send("/panic"); code != http.StatusInternalServerError || !strings.Contains(logged.String(), "boom") {
			t.Fatalf("ours=%v: %d, log %q", ours, code, logged.String())
		}
		for _, secret := range secrets {
			// Without the scrub the dump does hold them: the check can fail.
			if strings.Contains(logged.String(), secret) == ours {
				t.Errorf("ours=%v: %s in the log: %v", ours, secret, !ours)
			}
		}
	}
}
