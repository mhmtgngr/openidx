package migrations_test

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV285SAMLSignOn: a service provider registered before the migration gets
// the application its sign-on rules are read from, requiring no assignment and
// with no OAuth client; down takes it away and leaves other applications.
func TestV285SAMLSignOn(t *testing.T) {
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return n
	}
	exec("DROP SCHEMA public CASCADE")
	exec("CREATE SCHEMA public")
	m := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop())
	if err := m.MigrateTo(ctx, 282); err != nil {
		t.Fatalf("migrate to 282: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	exec(`INSERT INTO saml_service_providers (name, entity_id, acs_url, org_id)
		VALUES ('old', 'https://old.sp.example.test', 'https://old.sp.example.test/acs', $1)`, org)
	others := count(`SELECT COUNT(*) FROM applications`)
	if err := m.MigrateTo(ctx, 285); err != nil {
		t.Fatalf("migrate to 285: %v", err)
	}
	if n := count(`SELECT COUNT(*) FROM applications a JOIN saml_service_providers p
		ON a.client_id = 'saml:' || p.id::text AND a.org_id = p.org_id
		WHERE a.protocol = 'saml' AND a.enabled AND NOT COALESCE(a.require_assignment, false)`); n != 1 {
		t.Errorf("%d applications for the provider, want 1", n)
	}
	if n := count(`SELECT COUNT(*) FROM oauth_clients WHERE client_id LIKE 'saml:%'`); n != 0 {
		t.Error("an OAuth client was created")
	}
	if err := m.RollbackTo(ctx, 282); err != nil {
		t.Fatalf("back to 282: %v", err)
	}
	if n := count(`SELECT COUNT(*) FROM applications`); n != others {
		t.Errorf("%d applications after down, want %d", n, others)
	}
	if n := count(`SELECT COUNT(*) FROM information_schema.columns
		WHERE table_name = 'saml_sessions' AND column_name = 'idp_session_id'`); n != 0 {
		t.Error("down left the column")
	}
}
