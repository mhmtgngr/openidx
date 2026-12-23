package access

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// Slice 0 of the proxy path hardening (design "Dilim 0"): quick create is the
// one-call path that publishes a web application with OpenZiti and, when asked,
// BrowZer. Two rules are pinned here against the migrated schema.
//
//  1. BrowZer is frozen. While the install's BrowZer flag is off, a request for
//     a BrowZer route is refused with a 4xx before anything is written.
//  2. A failed Ziti or BrowZer step answers an error status and leaves nothing
//     half-made: no route row, no feature row, no Ziti service. The old handler
//     answered 201 and put the error in a response field.
//
// Each rule has the allowed side next to the refused side.

// quickCreateFixture is a Service with the real migrated database, the flag
// under test, and a FeatureManager. reconciler selects the path where Ziti and
// BrowZer are recorded without a controller, so the success path needs none.
// Without it and without a Ziti provider, the Ziti step fails with
// "Ziti manager not available", which is the failure the tests inject.
type quickCreateFixture struct {
	s   *Service
	ctx context.Context
	org string
	t   *testing.T
}

func newQuickCreateFixture(t *testing.T, browzerFlag, reconciler bool) *quickCreateFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010" // seeded by migrations

	logger := zap.NewNop()
	fm := NewFeatureManager(db, logger)
	fm.SetReconcilerEnabled(reconciler)
	s := &Service{
		db:             db,
		config:         &config.Config{BrowZerEnabled: browzerFlag},
		logger:         logger,
		featureManager: fm,
	}
	return &quickCreateFixture{s: s, ctx: ctx, org: org, t: t}
}

// post sends a quick-create body through the handler as the organization's
// administrator and returns the status and the decoded answer.
func (f *quickCreateFixture) post(body string) (int, map[string]interface{}) {
	f.t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/access/services/quick-create", strings.NewReader(body)).
		WithContext(orgctx.With(f.ctx, orgctx.Org{ID: f.org}))
	c.Request.Header.Set("Content-Type", "application/json")
	f.s.handleQuickCreate(c)
	var out map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// rows counts what a refused or failed request left behind, by route name.
func (f *quickCreateFixture) rows(name string) (routes, features int) {
	f.t.Helper()
	if err := f.s.db.Pool.QueryRow(f.ctx,
		`SELECT COUNT(*) FROM proxy_routes WHERE name = $1 AND org_id = $2::uuid`, name, f.org).Scan(&routes); err != nil {
		f.t.Fatalf("count routes: %v", err)
	}
	if err := f.s.db.Pool.QueryRow(f.ctx,
		`SELECT COUNT(*) FROM service_features sf
		   JOIN proxy_routes pr ON pr.id = sf.route_id
		  WHERE pr.name = $1 AND pr.org_id = $2::uuid`, name, f.org).Scan(&features); err != nil {
		f.t.Fatalf("count features: %v", err)
	}
	return routes, features
}

// browzerOn reads the route's stored BrowZer flag.
func (f *quickCreateFixture) browzerOn(name string) bool {
	f.t.Helper()
	var on bool
	if err := f.s.db.Pool.QueryRow(f.ctx,
		`SELECT COALESCE(browzer_enabled, false) FROM proxy_routes WHERE name = $1 AND org_id = $2::uuid`, name, f.org).Scan(&on); err != nil {
		f.t.Fatalf("read browzer flag of %s: %v", name, err)
	}
	return on
}

// TestQuickCreateRefusesABrowZerRouteWhileBrowZerIsOff: with the flag off, a
// BrowZer route is refused with a 4xx and nothing is written; the same request
// without BrowZer is published, so the refusal is about BrowZer and not about
// the route.
func TestQuickCreateRefusesABrowZerRouteWhileBrowZerIsOff(t *testing.T) {
	f := newQuickCreateFixture(t, false, true)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	name := "bz-off-" + suffix
	code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true,"browzer_enabled":true}`, name, name))
	if code < 400 || code > 499 {
		t.Fatalf("a BrowZer route with BrowZer off: status %d (%v), want a 4xx", code, body)
	}
	if routes, features := f.rows(name); routes != 0 || features != 0 {
		t.Errorf("a refused BrowZer request left %d route(s) and %d feature row(s)", routes, features)
	}

	// Allowed side: the same application without BrowZer is published with
	// Ziti, the way an install with BrowZer off is meant to publish.
	ok := "ziti-only-" + suffix
	code, body = f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true}`, ok, ok))
	if code != http.StatusCreated {
		t.Fatalf("a Ziti-only route with BrowZer off: status %d (%v), want 201", code, body)
	}
	if routes, _ := f.rows(ok); routes != 1 {
		t.Errorf("the Ziti-only route was not stored (%d rows)", routes)
	}
	if f.browzerOn(ok) {
		t.Errorf("the Ziti-only route carries a BrowZer flag")
	}
}

// TestQuickCreateWithBrowZerOnStoresBothFeatures: the allowed case of the
// flag. With the flag on, the same request publishes a route with Ziti and
// BrowZer both on, and answers 201.
func TestQuickCreateWithBrowZerOnStoresBothFeatures(t *testing.T) {
	f := newQuickCreateFixture(t, true, true)
	name := fmt.Sprintf("bz-on-%d", time.Now().UnixNano())

	code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true,"browzer_enabled":true}`, name, name))
	if code != http.StatusCreated {
		t.Fatalf("a BrowZer route with BrowZer on: status %d (%v), want 201", code, body)
	}
	if _, ok := body["ziti_error"]; ok {
		t.Errorf("a successful answer carries ziti_error: %v", body)
	}
	if _, ok := body["browzer_error"]; ok {
		t.Errorf("a successful answer carries browzer_error: %v", body)
	}
	if !f.browzerOn(name) {
		t.Errorf("the BrowZer route is stored without its BrowZer flag")
	}
}

// TestQuickCreateAnswersAnErrorAndLeavesNothingWhenTheZitiStepFails: the Ziti
// step has no controller to write to, so it fails. The answer is an error
// status, not 201 with ziti_error, and the route row is gone. The allowed side
// is the same request without the Ziti step, which is published.
func TestQuickCreateAnswersAnErrorAndLeavesNothingWhenTheZitiStepFails(t *testing.T) {
	f := newQuickCreateFixture(t, false, false) // imperative mode, no Ziti manager
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	name := "zfail-" + suffix
	code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true}`, name, name))
	if code < 500 || code > 599 {
		t.Fatalf("a failed Ziti step answered %d (%v), want a 5xx", code, body)
	}
	if _, ok := body["ziti_error"]; ok {
		t.Errorf("the error is still answered inside a 2xx-shaped body: %v", body)
	}
	if routes, features := f.rows(name); routes != 0 || features != 0 {
		t.Errorf("a failed Ziti step left %d route(s) and %d feature row(s)", routes, features)
	}

	// Allowed side: without the Ziti step there is nothing to fail.
	ok := "plain-" + suffix
	code, body = f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test"}`, ok, ok))
	if code != http.StatusCreated {
		t.Fatalf("a plain route with no Ziti step: status %d (%v), want 201", code, body)
	}
}

// TestQuickCreateAnswersAnErrorAndLeavesNothingWhenTheBrowZerStepFails: Ziti
// succeeds and the BrowZer write is refused by the database (a trigger on the
// feature row, installed for this test only). The answer is an error status and
// the route, with its Ziti feature row, is removed. The allowed side is the same
// install with the BrowZer write allowed, which answers 201 with both on.
func TestQuickCreateAnswersAnErrorAndLeavesNothingWhenTheBrowZerStepFails(t *testing.T) {
	f := newQuickCreateFixture(t, true, true)
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())

	// The fault: a BrowZer feature row may not be switched on.
	if _, err := f.s.db.Pool.Exec(f.ctx, `
		CREATE OR REPLACE FUNCTION test_refuse_browzer_feature() RETURNS trigger AS $$
		BEGIN RAISE EXCEPTION 'injected: browzer feature write refused'; END
		$$ LANGUAGE plpgsql`); err != nil {
		t.Fatalf("install fault function: %v", err)
	}
	if _, err := f.s.db.Pool.Exec(f.ctx, `
		CREATE TRIGGER test_refuse_browzer BEFORE UPDATE ON service_features
		FOR EACH ROW WHEN (NEW.feature_name = 'browzer' AND NEW.enabled)
		EXECUTE FUNCTION test_refuse_browzer_feature()`); err != nil {
		t.Fatalf("install fault trigger: %v", err)
	}

	name := "bzfail-" + suffix
	code, body := f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true,"browzer_enabled":true}`, name, name))
	if code < 500 || code > 599 {
		t.Fatalf("a failed BrowZer step answered %d (%v), want a 5xx", code, body)
	}
	if _, ok := body["browzer_error"]; ok {
		t.Errorf("the error is still answered inside a 2xx-shaped body: %v", body)
	}
	if routes, features := f.rows(name); routes != 0 || features != 0 {
		t.Errorf("a failed BrowZer step left %d route(s) and %d feature row(s)", routes, features)
	}

	// Allowed side: with the write allowed again, the same request is published.
	if _, err := f.s.db.Pool.Exec(f.ctx, `DROP TRIGGER test_refuse_browzer ON service_features`); err != nil {
		t.Fatalf("remove fault trigger: %v", err)
	}
	ok := "bzok-" + suffix
	code, body = f.post(fmt.Sprintf(`{"name":%q,"target_url":"http://app.example.test:8080","domain":"%s.example.test","ziti_enabled":true,"browzer_enabled":true}`, ok, ok))
	if code != http.StatusCreated {
		t.Fatalf("the same BrowZer request without the fault: status %d (%v), want 201", code, body)
	}
}
