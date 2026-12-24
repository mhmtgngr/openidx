package middleware_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/admin"
	adminhandlers "github.com/openidx/openidx/internal/admin/handlers"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/governance"
	"github.com/openidx/openidx/internal/notifications"
	"github.com/openidx/openidx/internal/organization"
	"github.com/openidx/openidx/internal/provisioning"
)

// openToEverySignedInUser calls every route the three guarded services serve,
// as a signed-in user with no role but "user" and with OPA off, and returns the
// ones no gate refuses. The services have no database here, so a request that
// gets past the gates ends in a panic (599) or an error of the handler's own;
// only a 401 or a 403 is a gate.
func openToEverySignedInUser(t *testing.T) []string {
	t.Helper()
	gin.SetMode(gin.TestMode)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "use": "sig", "kid": "k", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	defer jwks.Close()
	cfg := censusConfig()
	cfg.OAuthJWKSURL, cfg.OAuthIssuer = jwks.URL, "https://issuer.test"
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": cfg.OAuthIssuer, "sub": "11111111-1111-1111-1111-111111111111", "aud": "admin-console",
		"client_id": "admin-console", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"roles": []string{"user"}, "scope": "openid", "openidx_api": true,
		"org_id": "00000000-0000-0000-0000-000000000010",
	})
	tok.Header["kid"], tok.Header["typ"] = "k", "at+jwt"
	bearer, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}

	db, redis, log := &database.PostgresDB{}, &database.RedisClient{}, zap.NewNop()
	recovered := gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) { c.AbortWithStatus(599) })
	gov, prov, adm := gin.New(), gin.New(), gin.New()
	gov.Use(recovered)
	prov.Use(recovered)
	adm.Use(recovered)
	governance.RegisterRoutes(gov, governance.NewService(db, redis, cfg, log))
	provisioning.RegisterRoutes(prov, provisioning.NewService(db, redis, cfg, log))
	v1 := adm.Group("/api/v1", func(c *gin.Context) {
		c.Set("user_id", "11111111-1111-1111-1111-111111111111")
		c.Set("roles", []string{"user"})
	})
	admin.RegisterRoutes(v1, admin.NewService(db, redis, cfg, log))
	organization.RegisterRoutes(v1, organization.NewService(db, redis, cfg, log))
	notifications.RegisterRoutes(v1, notifications.NewService(db, log))
	adminhandlers.RegisterAllRoutes(v1, db.Pool, log, admin.RequireAdmin())

	var open []string
	for name, e := range map[string]*gin.Engine{"governance": gov, "provisioning": prov, "admin": adm} {
		n := map[int]int{}
		for _, ri := range e.Routes() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			req := httptest.NewRequest(ri.Method, concreteFor(ri.Path), strings.NewReader("{}")).WithContext(ctx)
			req = req.WithContext(orgctx.With(ctx, orgctx.Org{ID: "00000000-0000-0000-0000-000000000010"}))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+bearer)
			w := httptest.NewRecorder()
			e.ServeHTTP(w, req)
			cancel()
			n[w.Code]++
			if w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
				open = append(open, ri.Method+" "+ri.Path)
			}
		}
		if n[http.StatusForbidden] == 0 || n[http.StatusUnauthorized] > 0 {
			t.Fatalf("%s answered %v; the test's token is no longer accepted, or its gates are gone", name, n)
		}
	}
	sort.Strings(open)
	return open
}

var (
	signedInTable = regexp.MustCompile(`(?s)signed_in_routes := \{\n(.*?)\n\}`)
	methodRow     = regexp.MustCompile(`(?s)"([A-Z]+)": \{(.*?)\}`)
)

// With OPA in the request path the policy is an allow-list, and governance's
// own administrator checks step aside for it. So a route a service opens to
// every signed-in user must be in the policy's table, or turning OPA on locks
// people out of their own access requests; and a route in the table that no
// service opens hands everyone what the service kept for administrators.
func TestThePolicyOpensExactlyTheRoutesTheServicesOpen(t *testing.T) {
	raw, err := os.ReadFile(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	block := signedInTable.FindStringSubmatch(string(raw))
	if block == nil {
		t.Fatalf("no signed_in_routes table in %s", policyFile)
	}
	inPolicy := map[string]bool{}
	for _, row := range methodRow.FindAllStringSubmatch(block[1], -1) {
		for _, route := range quoted.FindAllStringSubmatch(row[2], -1) {
			inPolicy[row[1]+" "+route[1]] = true
		}
	}
	open := map[string]bool{}
	for _, route := range openToEverySignedInUser(t) {
		open[route] = true
		if !inPolicy[route] {
			t.Errorf("%s is open to every signed-in user, and the policy refuses it: add it to signed_in_routes", route)
		}
	}
	if len(open) < 30 {
		t.Fatalf("only %d open route(s) found; this test is checking almost nothing", len(open))
	}
	for route := range inPolicy {
		if !open[route] {
			t.Errorf("signed_in_routes opens %s to everyone, and no service does", route)
		}
	}
}
