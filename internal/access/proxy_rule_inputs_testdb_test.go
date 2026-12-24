package access

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/migrations"
)

// A route's inline policy may read the request's method and request-target.
// Both HTTP paths judge it on the request they decide: the built-in proxy on
// the request it carries, forward-auth on the method and target the edge
// states. These tests send the same requests through both and hold the proxy
// to what it carries, not to what a caller writes in X-Forwarded-* headers.

// ruleInputsFixture is one route on the built-in proxy with one signed-in
// session, and the forward-auth decide endpoint over the same service.
type ruleInputsFixture struct {
	ctx     context.Context
	db      *database.PostgresDB
	svc     *Service
	routeID string
	host    string
	cookie  string
	hits    atomic.Int32 // requests the upstream received
	proxy   *httptest.Server
	decide  *gin.Engine
}

func newRuleInputsFixture(t *testing.T, roles []string) *ruleInputsFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	f := &ruleInputsFixture{ctx: ctx, db: db}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.hits.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)

	const org = "00000000-0000-0000-0000-000000000010"
	suffix := fmt.Sprint(time.Now().UnixNano())
	f.host = "reports-" + suffix + ".example.test"
	var userID string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, $3, $4, true) RETURNING id::text`,
		org, "reports-"+suffix, "https://"+f.host, upstream.URL).Scan(&f.routeID); err != nil {
		t.Fatalf("seed route: %v", err)
	}
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, enabled) VALUES ($1::uuid, $2, $3, true) RETURNING id::text`,
		org, "rep-"+suffix, "rep-"+suffix+"@example.test").Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}

	mini := miniredis.RunT(t)
	rc := goredis.NewClient(&goredis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	f.cookie = "cookie-" + suffix
	blob, _ := json.Marshal(map[string]interface{}{
		"id": "sess-" + suffix, "user_id": userID, "email": "rep-" + suffix + "@example.test", "roles": roles, "host": f.host, "org_id": org,
		"expires": time.Now().Add(time.Hour).Unix(), "last_active": time.Now().Unix(),
	})
	if err := rc.Set(ctx, "proxy_session:"+hashToken(f.cookie), blob, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}

	f.svc = &Service{db: db, redis: &database.RedisClient{Client: rc}, logger: zap.NewNop(),
		config: &config.Config{}, auditService: NewUnifiedAuditService(db, zap.NewNop())}
	r := gin.New()
	r.NoRoute(f.svc.handleProxy)
	f.proxy = httptest.NewServer(r)
	t.Cleanup(f.proxy.Close)

	f.decide = gin.New()
	f.decide.GET("/decide", f.svc.handleAuthDecide)
	return f
}

// setRule replaces the route's inline policy. There is no route cache, so the
// next request reads the new rule.
func (f *ruleInputsFixture) setRule(t *testing.T, rule string) {
	t.Helper()
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE proxy_routes SET inline_policy = $1 WHERE id = $2::uuid`, rule, f.routeID); err != nil {
		t.Fatal(err)
	}
}

// proxyRequest sends one request to the built-in proxy for the route's host,
// with the session cookie and any extra headers, and returns the status and body.
func (f *ruleInputsFixture) proxyRequest(t *testing.T, method, target string, extra http.Header) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, f.proxy.URL+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = f.host
	req.AddCookie(&http.Cookie{Name: plainSessionName, Value: f.cookie})
	for k, v := range extra {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// forwardAuth sends the edge's decide request: a GET to the decide endpoint,
// carrying exactly the headers given and the session cookie.
func (f *ruleInputsFixture) forwardAuth(h http.Header) int {
	req := httptest.NewRequest(http.MethodGet, "/decide", nil)
	for k, v := range h {
		req.Header[k] = v
	}
	req.AddCookie(&http.Cookie{Name: plainSessionName, Value: f.cookie})
	w := httptest.NewRecorder()
	f.decide.ServeHTTP(w, req)
	return w.Code
}

// edgeHeaders is what the edge states about the request it forwards.
func (f *ruleInputsFixture) edgeHeaders(method, target string) http.Header {
	return http.Header{
		"X-Forwarded-Host":   {f.host},
		"X-Forwarded-Method": {method},
		"X-Forwarded-Uri":    {target},
	}
}

// TestARouteRuleOnMethodOrPathBindsOnBothProxyPaths is the parity pin. Each
// rule is held to its allowed requests (200, and the upstream is reached) and
// its refused requests (403 with the policy's reason, and the upstream is not
// reached), on the built-in proxy, and at the decide endpoint with the same
// request stated by the edge. The first refused row is the one the built-in
// proxy passed for every request before this change.
func TestARouteRuleOnMethodOrPathBindsOnBothProxyPaths(t *testing.T) {
	f := newRuleInputsFixture(t, []string{"staff"})
	type req struct{ method, target string }
	cases := []struct {
		rule   string
		allow  []req
		refuse []req
	}{
		{`request.method != "DELETE"`,
			[]req{{"GET", "/reports"}}, []req{{"DELETE", "/reports"}}},
		{`request.method not_in ["PUT","PATCH","DELETE"]`,
			[]req{{"POST", "/orders"}}, []req{{"PUT", "/orders/1"}}},
		{`NOT request.path matches "^/admin(/|\?|$)"`,
			[]req{{"GET", "/reports"}}, []req{{"GET", "/admin/users"}}},
		{`request.method in ["GET","HEAD"]`,
			[]req{{"GET", "/"}, {"HEAD", "/"}}, []req{{"POST", "/"}}},
		{`request.path matches "^/api/"`,
			[]req{{"GET", "/api/items"}}, []req{{"GET", "/internal"}}},
		{`user.roles in ["staff"] AND (request.method == "GET" OR request.path matches "^/api/")`,
			[]req{{"POST", "/api/items"}}, []req{{"POST", "/settings"}}},
		{`request.path == "/reports"`,
			[]req{{"GET", "/reports"}}, []req{{"GET", "/reports?page=2"}}},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			f.setRule(t, tc.rule)
			for _, r := range tc.allow {
				before := f.hits.Load()
				code, body := f.proxyRequest(t, r.method, r.target, nil)
				if code != http.StatusOK || f.hits.Load() != before+1 || (r.method != http.MethodHead && body != "upstream-ok") {
					t.Errorf("proxy %s %s: %d %q, want the upstream", r.method, r.target, code, body)
				}
				if code := f.forwardAuth(f.edgeHeaders(r.method, r.target)); code != http.StatusOK {
					t.Errorf("decide %s %s: %d, want 200", r.method, r.target, code)
				}
			}
			for _, r := range tc.refuse {
				before := f.hits.Load()
				code, body := f.proxyRequest(t, r.method, r.target, nil)
				if code != http.StatusForbidden || !strings.Contains(body, "inline policy denied") || f.hits.Load() != before {
					t.Errorf("proxy %s %s: %d %q, want 403 and no upstream", r.method, r.target, code, body)
				}
				if code := f.forwardAuth(f.edgeHeaders(r.method, r.target)); code != http.StatusForbidden {
					t.Errorf("decide %s %s: %d, want 403", r.method, r.target, code)
				}
			}
		})
	}
}

// The built-in proxy judges the request it carries. X-Forwarded-Method and
// X-Forwarded-Uri are whatever the caller typed, so they change nothing. A
// lower-case method is judged as the upper-case method it names.
func TestTheBuiltInProxyJudgesTheRequestItCarriesNotWhatTheCallerSays(t *testing.T) {
	f := newRuleInputsFixture(t, []string{"staff"})
	f.setRule(t, `request.method != "DELETE" AND NOT request.path matches "^/admin"`)
	spoof := func(method, target string) http.Header {
		return http.Header{"X-Forwarded-Method": {method}, "X-Forwarded-Uri": {target}}
	}

	// GET /reports with headers that name a DELETE of /admin is still a GET of /reports.
	if code, _ := f.proxyRequest(t, http.MethodGet, "/reports", spoof(http.MethodDelete, "/admin")); code != http.StatusOK || f.hits.Load() != 1 {
		t.Fatalf("GET /reports with the caller's DELETE /admin headers: %d, want the upstream", code)
	}
	for _, r := range []struct {
		name, method, target string
		hdr                  http.Header
	}{
		{"DELETE /reports with the caller's GET headers", http.MethodDelete, "/reports", spoof(http.MethodGet, "/reports")},
		{"GET /admin/users with the caller's /reports header", http.MethodGet, "/admin/users", spoof(http.MethodGet, "/reports")},
		{"a lower-case delete is the DELETE it names", "delete", "/reports", nil},
	} {
		t.Run(r.name, func(t *testing.T) {
			before := f.hits.Load()
			if code, _ := f.proxyRequest(t, r.method, r.target, r.hdr); code != http.StatusForbidden || f.hits.Load() != before {
				t.Errorf("%s %s: %d, want 403 and no upstream", r.method, r.target, code)
			}
		})
	}
}

// Forward-auth refuses a rule that reads the method or the target when the edge
// does not state it. Before, the method fell back to the decide request's own
// method and the target was empty, so an exclusion passed. A rule that reads
// neither is decided as before, and so is a rule the edge's stated values pass.
func TestForwardAuthRefusesARuleItWasNotToldTheRequestFor(t *testing.T) {
	f := newRuleInputsFixture(t, []string{"staff"})
	onlyHost := http.Header{"X-Forwarded-Host": {f.host}}
	for _, tt := range []struct {
		name string
		rule string
		h    http.Header
		want int
	}{
		{"no rule", "", onlyHost, http.StatusOK},
		{"a rule that reads roles", `user.roles in ["staff"]`, onlyHost, http.StatusOK},
		{"an exclusion on the method, not stated", `request.method != "DELETE"`, onlyHost, http.StatusForbidden},
		{"an exclusion on the target, not stated", `NOT request.path matches "^/admin"`,
			http.Header{"X-Forwarded-Host": {f.host}, "X-Forwarded-Method": {"GET"}}, http.StatusForbidden},
		{"an exclusion on the method, stated as GET", `request.method != "DELETE"`,
			http.Header{"X-Forwarded-Host": {f.host}, "X-Forwarded-Method": {"GET"}}, http.StatusOK},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f.setRule(t, tt.rule)
			if code := f.forwardAuth(tt.h); code != tt.want {
				t.Errorf("decide: %d, want %d", code, tt.want)
			}
		})
	}
}
