package migrations_test

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV281AgentSignedRequests: a device enrolled before the migration is one
// that has not signed; a used signature is kept once and leaves with its
// device; down takes both away.
func TestV281AgentSignedRequests(t *testing.T) {
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	exec := func(q string, args ...interface{}) int64 {
		t.Helper()
		tag, err := db.Pool.Exec(ctx, q, args...)
		if err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return tag.RowsAffected()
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
	if err := m.MigrateTo(ctx, 280); err != nil {
		t.Fatalf("migrate to 280: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	exec(`INSERT INTO enrolled_agents (agent_id, device_id, status, auth_token_hash, org_id)
		VALUES ('agent-281', 'device-281', 'active', 'hash', $1)`, org)
	if err := m.MigrateTo(ctx, 281); err != nil {
		t.Fatalf("migrate to 281: %v", err)
	}
	if n := count(`SELECT COUNT(*) FROM enrolled_agents WHERE device_signs_requests_at IS NULL AND agent_id = 'agent-281'`); n != 1 {
		t.Error("a device enrolled before the migration is held to signing")
	}
	const use = `INSERT INTO agent_request_signatures (agent_id, org_id, signature_id, expires_at)
		VALUES ('agent-281', $1, 'r', NOW()) ON CONFLICT DO NOTHING`
	if first, second := exec(use, org), exec(use, org); first != 1 || second != 0 {
		t.Errorf("one signature was recorded %d and then %d times", first, second)
	}
	if n := count(`SELECT COUNT(*) FROM pg_class WHERE relname = 'agent_request_signatures' AND relrowsecurity AND relforcerowsecurity`); n != 1 {
		t.Error("agent_request_signatures is not under forced row-level security")
	}
	exec(`DELETE FROM enrolled_agents WHERE agent_id = 'agent-281'`)
	if n := count(`SELECT COUNT(*) FROM agent_request_signatures`); n != 0 {
		t.Errorf("%d signatures outlived their device", n)
	}
	if err := m.RollbackTo(ctx, 280); err != nil {
		t.Fatalf("back to 280: %v", err)
	}
	if n := count(`SELECT (SELECT COUNT(*) FROM information_schema.columns WHERE column_name = 'device_signs_requests_at')
		+ (SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'agent_request_signatures')`); n != 0 {
		t.Errorf("down left %d of the two behind", n)
	}
}
