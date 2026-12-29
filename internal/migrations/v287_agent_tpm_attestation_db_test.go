package migrations_test

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV287AgentTPMAttestation: the three columns come with the migration and
// go with its rollback.
func TestV287AgentTPMAttestation(t *testing.T) {
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	for _, q := range []string{"DROP SCHEMA public CASCADE", "CREATE SCHEMA public"} {
		if _, err := db.Pool.Exec(ctx, q); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	columns := func() (n int) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM information_schema.columns
			WHERE (table_name = 'enrolled_agents' AND column_name IN ('tpm_challenge', 'tpm_attestation'))
			   OR (table_name = 'org_agent_settings' AND column_name = 'tpm_ek_roots')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	m := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop())
	if err := m.MigrateTo(ctx, 287); err != nil {
		t.Fatalf("migrate to 287: %v", err)
	}
	if n := columns(); n != 3 {
		t.Errorf("%d columns after up, want 3", n)
	}
	if err := m.RollbackTo(ctx, 286); err != nil {
		t.Fatalf("back to 286: %v", err)
	}
	if n := columns(); n != 0 {
		t.Errorf("%d columns after down, want 0", n)
	}
}
