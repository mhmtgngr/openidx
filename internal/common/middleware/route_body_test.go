package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestMaxRouteBodySizeAndNoStore(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(SecurityHeadersForEnv(false), MaxRouteBodySize(8, "/api/big/:id"))
	read := func(c *gin.Context) {
		if _, err := io.ReadAll(c.Request.Body); err != nil {
			c.Status(http.StatusRequestEntityTooLarge)
			return
		}
		c.Status(http.StatusOK)
	}
	r.POST("/api/small", read)
	r.POST("/api/big/:id", read)
	r.GET("/api/public", func(c *gin.Context) { c.Header("Cache-Control", "public, max-age=60"); c.Status(200) })
	r.GET("/page", func(c *gin.Context) { c.Status(200) })
	r.NoRoute(read)

	for _, tc := range []struct {
		method, path, body string
		chunked            bool
		code               int
		cache              string
	}{
		{"POST", "/api/small", "12345678", false, 200, "no-store"},
		{"POST", "/api/small", "123456789", false, 413, "no-store"},
		{"POST", "/api/small", "123456789", true, 413, "no-store"},
		{"POST", "/api/big/1", "123456789", false, 200, "no-store"},
		// Forwarded to a published application: neither rule is ours to set.
		{"POST", "/api/theirs", "123456789", false, 200, ""},
		{"GET", "/api/public", "", false, 200, "public, max-age=60"},
		{"GET", "/page", "", false, 200, ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		if tc.chunked {
			req.ContentLength = -1
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != tc.code || w.Header().Get("Cache-Control") != tc.cache {
			t.Errorf("%s %s chunked=%v: %d %q, want %d %q", tc.method, tc.path, tc.chunked,
				w.Code, w.Header().Get("Cache-Control"), tc.code, tc.cache)
		}
	}
}
