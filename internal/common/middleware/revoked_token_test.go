package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/revocation"
)

func TestAVerifierRefusesARevokedToken(t *testing.T) {
	const kid = "revoked-token-kid"
	jwks := newFlippableJWKSServer(t, kid, &accessTokenKey.PublicKey)
	gin.SetMode(gin.TestMode)
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	ctx := context.Background()
	verifiers := map[string]gin.HandlerFunc{"Auth": Auth(jwks.srv.URL), "SoftAuth": SoftAuth(jwks.srv.URL)}
	want := func(what, bearer string, status int) {
		t.Helper()
		for name, auth := range verifiers {
			r := gin.New()
			r.Use(RevocationRecord(client, zap.NewNop()))
			r.GET("/", auth, func(c *gin.Context) { c.Status(http.StatusOK) })
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+bearer)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != status {
				t.Errorf("%s, %s: %d %s, want %d", name, what, w.Code, w.Body.String(), status)
			}
		}
	}
	mint := func(sub string, iat time.Time) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"sub": sub, "iat": float64(iat.Unix()), "exp": float64(time.Now().Add(time.Hour).Unix()),
			"roles": []interface{}{"admin"}, APIAccessClaim: true, OrgIDClaim: DefaultOrgID,
		})
		tok.Header["kid"], tok.Header["typ"] = kid, AccessTokenType
		signed, err := tok.SignedString(accessTokenKey)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	past := time.Now().Add(-time.Hour)
	one, other, cut := mint("u1", past), mint("u2", past), mint("u3", past)

	client.Set(ctx, revocation.AccessTokenBlacklistKey(one), "1", time.Hour)
	if err := revocation.RevokeUserTokens(ctx, client, "u3"); err != nil {
		t.Fatal(err)
	}
	want("a revoked token", one, http.StatusUnauthorized)
	want("a token of a user who was cut off", cut, http.StatusUnauthorized)
	want("a token issued after the cut", mint("u3", time.Now().Add(time.Minute)), http.StatusOK)
	want("another user's token", other, http.StatusOK)
	mr.Close()
	want("no answer from Redis", other, http.StatusServiceUnavailable)
}

// Every service that verifies access tokens gives its verifiers the revocation
// record, and every file that binds a verified token to a request asks it.
func TestEveryServiceAsksWhetherATokenWasRevoked(t *testing.T) {
	read := func(path string) string {
		src, err := os.ReadFile("../../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		return string(src)
	}
	for _, svc := range []string{"access-service", "admin-api", "audit-service", "governance-service", "identity-service", "oauth-service", "provisioning-service"} {
		if !strings.Contains(read("cmd/"+svc+"/main.go"), "middleware.RevocationRecord(redis.RevocationDB(), log)") {
			t.Errorf("%s does not mount RevocationRecord", svc)
		}
	}
	cmd := exec.Command("git", "grep", "-l", "CheckTokenOrg(c, claims)", "--", "internal", ":!*_test.go")
	cmd.Dir = "../../.."
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("git grep: %v", err)
	}
	for _, file := range strings.Fields(string(out)) {
		src := read(file)
		if file != "internal/common/middleware/tokenorg.go" && !strings.Contains(src, "RefuseIfRevoked(") &&
			!strings.Contains(src, "TokenRevoked(") {
			t.Errorf("%s verifies a token without asking whether it was revoked", file)
		}
	}
}
