package access

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/migrations"
)

// A route that asks for a signed-in caller, in organization B, behind the
// APISIX forward-auth hook and the built-in proxy. A bearer is no session on an
// application's hostname, whichever organization it was minted in and whoever
// it names: org B's own person, org A's admin and a machine token naming no
// subject are all refused, at both enforcement points, before anything is
// forwarded.
func TestABearerOfAnyOrganizationIsRefusedOnAnApplicationRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, cleanup := setupTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	ctx := t.Context()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO organizations (id, name, slug) VALUES ($1::uuid, 'B', 'bearer-b')
		ON CONFLICT DO NOTHING`, bearerOrgB); err != nil {
		t.Fatalf("seed org: %v", err)
	}
	host := "payroll-bearer.example.test"
	if _, err := db.Pool.Exec(ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth, enabled)
		VALUES ($1::uuid, 'payroll-bearer', $2, 'http://127.0.0.1:9', true, true)`, bearerOrgB, "https://"+host); err != nil {
		t.Fatalf("seed route: %v", err)
	}
	mini := miniredis.RunT(t)
	s := &Service{
		db: db, logger: zap.NewNop(), oauthJWKSURL: bearerJWKS(t),
		redis:  &database.RedisClient{Client: redis.NewClient(&redis.Options{Addr: mini.Addr()})},
		config: &config.Config{},
	}
	r := gin.New()
	r.GET("/access/.auth/decide", s.handleAuthDecide)
	decide := func(bearer string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/access/.auth/decide", nil)
		req.Header.Set("X-Forwarded-Host", host)
		req.Header.Set("X-Forwarded-Uri", "/salaries")
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}

	if code := decide(bearerFor(t, bearerOrgA)); code != http.StatusUnauthorized {
		t.Errorf("org A's admin token on org B's route answered %d, want 401", code)
	}
	if code := decide(machineBearer(t, bearerOrgB)); code != http.StatusUnauthorized {
		t.Errorf("a machine token naming no subject answered %d, want 401", code)
	}
	if code := decide(bearerFor(t, bearerOrgB)); code != http.StatusUnauthorized {
		t.Errorf("org B's own token answered %d, want 401", code)
	}

	// The built-in reverse proxy, the other enforcement point: org A's token
	// is refused before anything is forwarded, and is not sent to sign in.
	p := gin.New()
	p.NoRoute(s.handleProxy)
	req := httptest.NewRequest(http.MethodGet, "/salaries", nil)
	req.Host = host
	req.Header.Set("Authorization", "Bearer "+bearerFor(t, bearerOrgA))
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" {
		t.Errorf("the built-in proxy answered org A's token on org B's route with %d (Location %q), want 401", w.Code, w.Header().Get("Location"))
	}
}
