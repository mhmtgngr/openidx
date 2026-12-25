package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/revocation"
)

func TestRefuseRevokedTokens(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	router := gin.New()
	router.Use(RefuseRevokedTokens(client, zap.NewNop()))
	router.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })
	call := func(authorization string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code
	}
	mint := func(sub string, iat time.Time) string {
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": sub, "iat": iat.Unix()}).SignedString([]byte("k"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	want := func(what string, got, code int) {
		t.Helper()
		if got != code {
			t.Errorf("%s: %d, want %d", what, got, code)
		}
	}
	ctx := context.Background()
	past := time.Now().Add(-time.Hour)
	one, other, cut := mint("u1", past), mint("u2", past), mint("u3", past)

	client.Set(ctx, revocation.AccessTokenBlacklistKey(one), "1", time.Hour)
	if err := revocation.RevokeUserTokens(ctx, client, "u3"); err != nil {
		t.Fatal(err)
	}
	want("a revoked token", call("Bearer "+one), http.StatusUnauthorized)
	want("a revoked token, lower-case scheme", call("bearer "+one), http.StatusUnauthorized)
	want("a token of a user who was cut off", call("Bearer "+cut), http.StatusUnauthorized)
	want("a token issued after the cut", call("Bearer "+mint("u3", time.Now().Add(time.Minute))), http.StatusOK)
	want("another user's token", call("Bearer "+other), http.StatusOK)
	want("no token", call(""), http.StatusOK)
	want("an API key", call("Bearer oidx_abc"), http.StatusOK)

	mr.Close()
	want("Redis down, a token", call("Bearer "+other), http.StatusServiceUnavailable)
	want("Redis down, no token", call(""), http.StatusOK)
}

// Every service that verifies access tokens has to ask whether they were
// revoked.
func TestEveryServiceRefusesRevokedTokens(t *testing.T) {
	mount := regexp.MustCompile(`middleware\.RefuseRevokedTokens\(redis\.RevocationDB\(\), log\)`)
	for _, svc := range []string{"access-service", "admin-api", "audit-service", "governance-service", "identity-service", "oauth-service", "provisioning-service"} {
		src, err := os.ReadFile("../../../cmd/" + svc + "/main.go")
		if err != nil {
			t.Fatal(err)
		}
		if !mount.Match(src) {
			t.Errorf("%s does not mount RefuseRevokedTokens", svc)
		}
	}
}
