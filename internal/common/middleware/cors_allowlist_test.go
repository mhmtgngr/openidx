package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCORSAllowlistAnswersOnlyListedOrigins(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		list         []string
		origin, want string
	}{
		{[]string{"https://console.example.test"}, "https://console.example.test", "https://console.example.test"},
		{[]string{"https://console.example.test"}, "https://evil.example.test", ""},
		{nil, "https://evil.example.test", ""},
		{[]string{"*"}, "https://evil.example.test", "*"},
	} {
		r := gin.New()
		r.Use(CORSAllowlist(tc.list))
		r.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })
		for method, status := range map[string]int{http.MethodGet: 200, http.MethodOptions: 204} {
			req := httptest.NewRequest(method, "/", nil)
			req.Header.Set("Origin", tc.origin)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if got := w.Header().Get("Access-Control-Allow-Origin"); got != tc.want || w.Code != status {
				t.Errorf("%s from %q with %v: %d, allow %q, want %d, %q", method, tc.origin, tc.list, w.Code, got, status, tc.want)
			}
		}
	}
}
