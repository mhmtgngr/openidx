package migrations_test

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV278RemovesUnusedUnsaltedBackupCodes: of an unused and a used unsalted
// code and a salted one, only the first goes.
func TestV278RemovesUnusedUnsaltedBackupCodes(t *testing.T) {
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	exec("DROP SCHEMA public CASCADE")
	exec("CREATE SCHEMA public")
	m := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop())
	if err := m.MigrateTo(ctx, 277); err != nil {
		t.Fatalf("migrate to 277: %v", err)
	}
	seed := func(hash string, used bool) {
		exec(`INSERT INTO mfa_backup_codes (user_id, code_hash, used, org_id)
			VALUES ('00000000-0000-0000-0000-000000000001', $1, $2, '00000000-0000-0000-0000-000000000010')`, hash, used)
	}
	unused, used, salted := strings.Repeat("a1", 32), strings.Repeat("b2", 32), "$2a$10$"+strings.Repeat("c", 53)
	seed(unused, false)
	seed(used, true)
	seed(salted, false)
	if err := m.MigrateTo(ctx, 278); err != nil {
		t.Fatalf("migrate to 278: %v", err)
	}
	for hash, want := range map[string]int{unused: 0, used: 1, salted: 1} {
		var n int
		if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM mfa_backup_codes WHERE code_hash = $1`, hash).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("%.8s: %d rows, want %d", hash, n, want)
		}
	}
}
