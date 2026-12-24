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

// An endpoint with a limit of its own is not counted here, and does not spend
// the allowance of the rest.
func TestASkippedPrefixIsNotCounted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	client := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	defer client.Close()
	r := gin.New()
	r.Use(DistributedRateLimit(client, RateLimitConfig{
		Requests: 2, Window: time.Hour, AuthRequests: 1, AuthWindow: time.Hour, SkipPrefixes: []string{"/own/"},
	}, zap.NewNop()))
	r.NoRoute(func(c *gin.Context) { c.Status(http.StatusOK) })
	for i, want := range []struct {
		path string
		code int
	}{{"/own/a", 200}, {"/own/a", 200}, {"/own/b", 200}, {"/owner", 200}, {"/other", 200}, {"/other", 429}, {"/own/a", 200}} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, want.path, nil))
		if w.Code != want.code {
			t.Errorf("request %d, %s: %d, want %d", i+1, want.path, w.Code, want.code)
		}
	}
}

// One service that finishes everybody's sign-in calls from one address. Its
// calls are not one person's allowance, and do not spend it either; the same
// path called by anybody else is counted as before.
func TestATrustedCallerIsNotCounted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	client := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	defer client.Close()
	r := gin.New()
	r.Use(DistributedRateLimit(client, RateLimitConfig{
		Requests: 10, Window: time.Hour, AuthRequests: 3, AuthWindow: time.Hour,
		TrustedCaller: func(c *gin.Context) bool { return ValidInternalToken(c.GetHeader(InternalTokenHeader), "secret") },
	}, zap.NewNop()))
	r.NoRoute(func(c *gin.Context) { c.Status(http.StatusOK) })
	send := func(token string) int {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
		if token != "" {
			req.Header.Set(InternalTokenHeader, token)
		}
		r.ServeHTTP(w, req)
		return w.Code
	}
	for i := range 20 {
		if got := send("secret"); got != http.StatusOK {
			t.Fatalf("trusted call %d: %d, want 200", i+1, got)
		}
	}
	for i, token := range []string{"", "wrong", ""} {
		if got := send(token); got != http.StatusOK {
			t.Fatalf("ordinary call %d: %d, want 200", i+1, got)
		}
	}
	for _, token := range []string{"", "wrong"} {
		if got := send(token); got != http.StatusTooManyRequests {
			t.Errorf("token %q after the allowance: %d, want 429", token, got)
		}
	}
}
