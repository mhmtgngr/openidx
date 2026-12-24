package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

// Sign-in has a smaller allowance than the rest. Counted together, opening the
// console spent it: after 20 requests of any kind from an address, nobody
// behind that address could sign in or renew a token.
func TestSignInHasAnAllowanceOfItsOwn(t *testing.T) {
	gin.SetMode(gin.TestMode)
	client := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	defer client.Close()

	r := gin.New()
	r.Use(DistributedRateLimit(client, RateLimitConfig{
		Requests: 10, Window: time.Hour, AuthRequests: 3, AuthWindow: time.Hour,
	}, zap.NewNop()))
	r.NoRoute(func(c *gin.Context) { c.Status(http.StatusOK) })
	send := func(path string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, nil))
		return w.Code
	}
	allowed := func(path string, n int) {
		t.Helper()
		for i := range n {
			if got := send(path); got != http.StatusOK {
				t.Fatalf("%s, request %d: %d, want 200", path, i+1, got)
			}
		}
		if got := send(path); got != http.StatusTooManyRequests {
			t.Errorf("%s, request %d: %d, want 429", path, n+1, got)
		}
	}

	allowed("/api/v1/dashboard", 10)
	allowed("/oauth/login", 3)
	// The sign-in paths share theirs: another path is not another allowance.
	if got := send("/oauth/token"); got != http.StatusTooManyRequests {
		t.Errorf("/oauth/token after the allowance: %d, want 429", got)
	}
}
