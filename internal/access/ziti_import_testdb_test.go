package access

import (
	"context"
	"testing"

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
