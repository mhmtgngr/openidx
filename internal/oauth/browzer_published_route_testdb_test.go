package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/testsupport"
	"github.com/openidx/openidx/internal/migrations"
)

// The clientless sign-in of a published route is bound by assignment whatever
// ACCESS_ASSIGNMENT_ENFORCE says; a route no publish path made keeps the flag.
func TestTheClientlessSignInOfAPublishedRouteBindsWithTheFlagOff(t *testing.T) {
	dsn, ok := testsupport.ScratchDatabase(t)
	if !ok {
		t.Skip("no database server configured")
	}
	db, err := database.NewPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	ctx := orgctx.WithBypassRLS(context.Background())
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010" // seeded by migrations
	const client = "browzer-test-client"
	q := func(sql string, args ...interface{}) string {
		t.Helper()
		var v string
		if err := db.Pool.QueryRow(ctx, sql, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return v
	}
	q(`INSERT INTO applications (client_id, name, type, enabled, org_id) VALUES ($1, 'clientless', 'web', true, $2::uuid) RETURNING id::text`, client, org)
	suffix := time.Now().Format("150405.000000000")[7:]
	route := func(name string, published, withApp bool) (string, string) {
		t.Helper()
		host := name + "-" + suffix + ".example.test"
		id := q(`INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth, browzer_enabled, requires_application)
			VALUES ($1::uuid, $2, $3, 'http://app.internal/', true, true, $4) RETURNING id::text`,
			org, name+suffix, "https://"+host, published)
		if !withApp {
			return host, ""
		}
		return host, q(`INSERT INTO applications (client_id, name, type, enabled, route_id, org_id)
			VALUES ($1, $1, 'proxy', true, $2::uuid, $3::uuid) RETURNING id::text`, "proxy-app-"+id, id, org)
	}
	user := func(name string) string {
		return q(`INSERT INTO users (org_id, username, email, enabled) VALUES ($1::uuid, $2, $3, true) RETURNING id::text`,
			org, name+suffix, name+suffix+"@example.test")
	}
	alice, bob := user("alice"), user("bob")
	published, app := route("published", true, true)
	orphan, _ := route("orphan", true, false)
	plain, _ := route("plain", false, true)
	q(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1::uuid, $2::uuid, $3::uuid) RETURNING user_id::text`, alice, app, org)

	s := &Service{db: db, logger: zap.NewNop(), config: &config.Config{BrowZerClientID: client}}
	gateAs := func(clientID, userID, host string) (bool, int) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil)
		c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: org}))
		return s.assignmentGateAllows(c, clientID, userID, "https://"+host+"/"), w.Code
	}
	gate := func(userID, host string) (bool, int) { t.Helper(); return gateAs(client, userID, host) }
	if ok, code := gate(alice, published); !ok {
		t.Errorf("the assigned user of a published route was refused: %d", code)
	}
	if ok, code := gate(bob, published); ok || code != http.StatusForbidden {
		t.Errorf("an unassigned user of a published route: allowed %v, %d, want 403", ok, code)
	}
	if ok, code := gate(alice, orphan); ok || code != http.StatusForbidden {
		t.Errorf("a published route with no application: allowed %v, %d, want 403", ok, code)
	}
	if ok, code := gate(bob, plain); !ok {
		t.Errorf("a route no publish path made, flag off: refused %d", code)
	}

	// The shared client needs no application row of its own: no migration
	// seeds one, and the route behind the redirect still decides.
	const rowless = "browzer-rowless-client"
	s.config.BrowZerClientID = rowless
	if ok, code := gateAs(rowless, alice, published); !ok {
		t.Errorf("no client row: the assigned user was refused: %d", code)
	}
	if ok, code := gateAs(rowless, bob, published); ok || code != http.StatusForbidden {
		t.Errorf("no client row: an unassigned user: allowed %v, %d, want 403", ok, code)
	}
	if ok, code := gateAs(rowless, alice, orphan); ok || code != http.StatusForbidden {
		t.Errorf("no client row: a published route with no application: allowed %v, %d, want 403", ok, code)
	}
	if ok, code := gateAs(rowless, bob, plain); !ok {
		t.Errorf("no client row: a route no publish path made: refused %d", code)
	}

	// A failed lookup of the shared client's row leaves the route unjudged, so
	// no code is issued for it; another client keeps the flag.
	s.config.BrowZerClientID = client
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE applications RENAME COLUMN require_assignment TO require_assignment_unreadable`); err != nil {
		t.Fatal(err)
	}
	if ok, code := gate(bob, published); ok || code != http.StatusServiceUnavailable {
		t.Errorf("unreadable client row: allowed %v, %d, want 503", ok, code)
	}
	if ok, code := gateAs("some-other-client", bob, published); !ok {
		t.Errorf("unreadable row of another client, flag off: refused %d", code)
	}
}
