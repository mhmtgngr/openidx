package migrations_test

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV277AssignmentsGoWithTheirApplication seeds one live and one orphan
// assignment of each kind at 276. 277 removes the orphans and keeps the live
// ones; from then on deleting the application removes them, and at 276 it did not.
func TestV277AssignmentsGoWithTheirApplication(t *testing.T) {
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	pool := db.Pool
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	exec("DROP SCHEMA public CASCADE")
	exec("CREATE SCHEMA public")
	m := migrations.NewMigrator(pool.Raw(), zap.NewNop())
	if err := m.MigrateTo(ctx, 276); err != nil {
		t.Fatalf("migrate to 276: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	app := func(client string) (id string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `INSERT INTO applications (client_id, name, type, protocol, org_id)
			VALUES ($1, $1, 'web', 'openid-connect', $2::uuid) RETURNING id::text`, client, org).Scan(&id); err != nil {
			t.Fatalf("seed application: %v", err)
		}
		exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id)
			VALUES ('00000000-0000-0000-0000-000000000001', $1::uuid, $2::uuid)`, id, org)
		exec(`INSERT INTO group_application_assignments (group_id, application_id, org_id)
			VALUES (gen_random_uuid(), $1::uuid, $2::uuid)`, id, org)
		return id
	}
	want := func(when, id string, n int) {
		t.Helper()
		var users, groups int
		if err := pool.QueryRow(ctx, `SELECT (SELECT COUNT(*) FROM user_application_assignments WHERE application_id = $1::uuid),
			(SELECT COUNT(*) FROM group_application_assignments WHERE application_id = $1::uuid)`, id).Scan(&users, &groups); err != nil {
			t.Fatal(err)
		}
		if users != n || groups != n {
			t.Errorf("%s: %d person and %d group assignments, want %d of each", when, users, groups, n)
		}
	}
	live, gone := app("v277-live"), app("v277-gone")
	exec(`DELETE FROM applications WHERE id = $1::uuid`, gone)
	want("276, application deleted", gone, 1)

	if err := m.MigrateTo(ctx, 277); err != nil {
		t.Fatalf("migrate to 277: %v", err)
	}
	want("277, orphans", gone, 0)
	want("277, live application", live, 1)
	exec(`DELETE FROM applications WHERE id = $1::uuid`, live)
	want("277, application deleted", live, 0)
}
