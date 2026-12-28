package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// A caller that reaches a limit is one line in the log, however long it goes on.
func TestReachingALimitIsLoggedOnce(t *testing.T) {
	resetMetrics()
	s, client := setupExtendedTestRedis(t)
	defer s.Close()
	core, logs := observer.New(zapcore.WarnLevel)
	router := gin.New()
	router.Use(DistributedRateLimit(client, RateLimitConfig{Requests: 3, Window: time.Hour, AuthRequests: 3, AuthWindow: time.Hour}, zap.New(core)))
	router.GET("/thing", func(c *gin.Context) { c.Status(http.StatusOK) })
	for i := range 10 {
		req := httptest.NewRequest(http.MethodGet, "/thing", nil)
		req.RemoteAddr = "192.0.2.7:1234"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if want := i >= 3; (w.Code == http.StatusTooManyRequests) != want {
			t.Fatalf("request %d: %d", i+1, w.Code)
		}
		if i == 2 && logs.Len() != 0 {
			t.Fatal("logged before the limit was reached")
		}
	}
	if n := logs.FilterMessage("rate limit reached").Len(); n != 1 {
		t.Errorf("%d lines, want 1", n)
	}
}
