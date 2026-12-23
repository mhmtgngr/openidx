package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// The overlay import writes a ziti_services row whose host and port are NOT
// NULL in the migrated schema. The fixtures that hand-build ziti_services make
// those columns nullable, so a test on them passes with the import broken; this
// one runs on the migrated schema.

const importZitiID = "svc-import-1"

// importFixture is a migrated database, a controller that lists one overlay
// service, and an organization context for the import to run as.
func importFixture(t *testing.T) (*Service, *zitiStub, *database.PostgresDB, context.Context) {
	t.Helper()
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)
	bypass := orgctx.WithBypassRLS(context.Background())
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(bypass, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: middleware.DefaultOrgID})

	stub := newZitiStub(t)
	stub.ok("GET /edge/management/v1/services",
		`{"data":[{"id":"`+importZitiID+`","name":"billing-app","roleAttributes":[]}]}`)

	s := &Service{
		db:           db,
		config:       &config.Config{},
		logger:       zap.NewNop(),
		zitiProvider: newZitiProviderWith(zitiManagerAgainst(t, stub, db)),
	}
	return s, stub, db, ctx
}

func importRowCount(t *testing.T, db *database.PostgresDB, ctx context.Context, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.Pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
		t.Fatalf("count (%s): %v", query, err)
	}
	return n
}

// Allowed: the import writes the service row, links it to a route, and the
// route is the one the service's name names.
func TestAnOverlayServiceImportLinksARouteAndAServiceRow(t *testing.T) {
	s, _, db, ctx := importFixture(t)

	res, err := s.importZitiService(ctx, &ImportServiceRequest{ZitiID: importZitiID})
	if err != nil {
		t.Fatalf("importing a discovered service failed: %v", err)
	}
	if res.RouteID == "" {
		t.Fatal("the import answered no route id")
	}
	if n := importRowCount(t, db, ctx,
		`SELECT COUNT(*) FROM ziti_services WHERE ziti_id = $1 AND route_id = $2::uuid AND name = 'billing-app'`,
		importZitiID, res.RouteID); n != 1 {
		t.Errorf("%d ziti_services rows link the imported service to its route; want 1", n)
	}
	if n := importRowCount(t, db, ctx,
		`SELECT COUNT(*) FROM proxy_routes WHERE id = $1::uuid AND ziti_enabled = true AND ziti_service_name = 'billing-app'`,
		res.RouteID); n != 1 {
		t.Errorf("%d overlay routes for the imported service; want 1", n)
	}
}

// Refused: a service that is already imported is refused, and the second
// attempt adds neither a route nor a service row.
func TestAnOverlayServiceImportThatIsRefusedLeavesNoRowBehind(t *testing.T) {
	s, _, db, ctx := importFixture(t)

	if _, err := s.importZitiService(ctx, &ImportServiceRequest{ZitiID: importZitiID}); err != nil {
		t.Fatalf("the first import failed: %v", err)
	}
	if _, err := s.importZitiService(ctx, &ImportServiceRequest{ZitiID: importZitiID}); err == nil {
		t.Fatal("a second import of an already imported service was accepted")
	}
	if n := importRowCount(t, db, ctx, `SELECT COUNT(*) FROM ziti_services WHERE ziti_id = $1`, importZitiID); n != 1 {
		t.Errorf("%d ziti_services rows for the service after a refused import; want 1", n)
	}
	if n := importRowCount(t, db, ctx, `SELECT COUNT(*) FROM proxy_routes WHERE ziti_service_name = 'billing-app'`); n != 1 {
		t.Errorf("%d routes for the service after a refused import; want 1", n)
	}
}

// Refused: the service row cannot be written, so the route written just before
// it is rolled back and nothing is left behind.
func TestAnOverlayServiceImportWhoseServiceRowIsRefusedRollsBackItsRoute(t *testing.T) {
	s, _, db, ctx := importFixture(t)
	refuseWrites(t, db, ctx, "ziti_services", "INSERT")

	if _, err := s.importZitiService(ctx, &ImportServiceRequest{ZitiID: importZitiID}); err == nil {
		t.Fatal("the import answered success although its service row was refused")
	}
	if n := importRowCount(t, db, ctx, `SELECT COUNT(*) FROM proxy_routes WHERE ziti_service_name = 'billing-app'`); n != 0 {
		t.Errorf("%d routes left behind by a refused import; want 0", n)
	}
	if n := importRowCount(t, db, ctx, `SELECT COUNT(*) FROM ziti_services WHERE ziti_id = $1`, importZitiID); n != 0 {
		t.Errorf("%d service rows left behind by a refused import; want 0", n)
	}
}

// postImport runs the single-import handler and answers its status code.
func postImport(t *testing.T, s *Service, ctx context.Context) int {
	t.Helper()
	s.ziti().initialized = true // the handler refuses a manager that is not up
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/access/ziti/import",
		strings.NewReader(`{"ziti_id":"`+importZitiID+`"}`)).WithContext(ctx)
	c.Request.Header.Set("Content-Type", "application/json")
	s.handleImportZitiService(c)
	return w.Code
}

func assertNoImportRows(t *testing.T, db *database.PostgresDB, ctx context.Context, name string) {
	t.Helper()
	bypass := orgctx.WithBypassRLS(ctx)
	if n := importRowCount(t, db, bypass, `SELECT COUNT(*) FROM ziti_services WHERE ziti_id = $1`, importZitiID); n != 0 {
		t.Errorf("%d service rows written by a refused import; want 0", n)
	}
	if n := importRowCount(t, db, bypass,
		`SELECT COUNT(*) FROM proxy_routes WHERE ziti_service_name = $1 AND org_id = $2`,
		name, middleware.DefaultOrgID); n != 0 {
		t.Errorf("%d routes written by a refused import; want 0", n)
	}
}

// Refused: a service name OpenIDX keeps for the install is not one an
// organization can take by importing it.
func TestAnOverlayServiceImportOfAReservedNameIsRefused(t *testing.T) {
	for _, name := range []string{"openidx-admin-api", BrowZerRouterServiceName} {
		t.Run(name, func(t *testing.T) {
			s, stub, db, ctx := importFixture(t)
			stub.ok("GET /edge/management/v1/services",
				`{"data":[{"id":"`+importZitiID+`","name":"`+name+`","roleAttributes":[]}]}`)

			if code := postImport(t, s, ctx); code != http.StatusConflict {
				t.Errorf("importing the reserved service %s answered %d; want 409", name, code)
			}
			assertNoImportRows(t, db, ctx, name)
		})
	}
}

// Refused: a name another organization's route already claims, although that
// organization has no service row for it yet.
func TestAnOverlayServiceImportOfAnotherOrganizationsNameIsRefused(t *testing.T) {
	s, _, db, ctx := importFixture(t)
	bypass := orgctx.WithBypassRLS(context.Background())
	var other string
	if err := db.Pool.QueryRow(bypass,
		`INSERT INTO organizations (name, slug) VALUES ('import-other', 'import-other') RETURNING id::text`).Scan(&other); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	if _, err := db.Pool.Exec(bypass, `
		INSERT INTO proxy_routes (name, from_url, to_url, ziti_enabled, ziti_service_name, enabled, org_id)
		VALUES ('other-billing', '/other-billing', 'http://billing.example.test', true, 'billing-app', true, $1)`,
		other); err != nil {
		t.Fatalf("seed the other organization's route: %v", err)
	}

	if code := postImport(t, s, ctx); code != http.StatusConflict {
		t.Errorf("importing another organization's service name answered %d; want 409", code)
	}
	assertNoImportRows(t, db, ctx, "billing-app")
}

// Allowed: the same handler imports a name nobody holds.
func TestAnOverlayServiceImportOfAFreeNameIsAccepted(t *testing.T) {
	s, _, _, ctx := importFixture(t)
	if code := postImport(t, s, ctx); code != http.StatusCreated {
		t.Fatalf("importing a free service name answered %d; want 201", code)
	}
}
