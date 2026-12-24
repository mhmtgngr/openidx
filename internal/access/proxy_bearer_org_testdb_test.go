package access

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth, enabled)
		VALUES ($1::uuid, 'payroll-bearer', $2, $3, true, true)`, bearerOrgB, "https://"+host, upstream.URL); err != nil {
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

	// The built-in reverse proxy, the other enforcement point. The request is a
	// browser navigation, so without the refusal it would be sent to sign in
	// (302 with a Location). Org B's own token, which the route's organization
	// minted, is refused with the refusal's own code, not forwarded and not sent
	// to sign in.
	p := gin.New()
	p.NoRoute(s.handleProxy)
	proxyGET := func(cookie, bearer string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/salaries", nil)
		req.Host = host
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: plainSessionName, Value: cookie})
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		return w
	}
	for name, bearer := range map[string]string{
		"org B's own token":        bearerFor(t, bearerOrgB),
		"org A's token":            bearerFor(t, bearerOrgA),
		"a machine token of org B": machineBearer(t, bearerOrgB),
	} {
		w := proxyGET("", bearer)
		if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" || !strings.Contains(w.Body.String(), "credential_not_for_route") {
			t.Errorf("the built-in proxy answered %s on org B's route with %d (Location %q, body %q), want the refusal's 401 credential_not_for_route",
				name, w.Code, w.Header().Get("Location"), w.Body.String())
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the application was reached %d times by a bearer, want none", hits.Load())
	}

	// The same person's session cookie on the same route is forwarded: the
	// refusal is for the bearer, not for the person.
	const cookie = "bearer-org-session"
	blob, err := json.Marshal(map[string]interface{}{
		"id": "sess-bearer-org", "user_id": bearerSubject, "email": "payroll@example.test", "roles": []string{},
		"host": sessionHost(host), "org_id": bearerOrgB,
		"expires": time.Now().Add(time.Hour).Unix(), "last_active": time.Now().Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.redis.Client.Set(context.Background(), "proxy_session:"+hashToken(cookie), blob, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	if w := proxyGET(cookie, ""); w.Code != http.StatusOK || w.Body.String() != "upstream-ok" {
		t.Errorf("the person's session cookie on the same route answered %d %q, want 200 forwarded", w.Code, w.Body.String())
	}
	if hits.Load() != 1 {
		t.Errorf("the application was reached %d times, want 1 (the session's request only)", hits.Load())
	}
}
