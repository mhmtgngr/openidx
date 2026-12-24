package migrations_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV272LinksEveryPublishedRouteToAnApplication applies 271, seeds the
// shapes an installation can hold, applies 272 and checks what each one
// became:
//
//   - a one-click route with no application (r1) and a published route whose
//     published app record is gone (r5) each get one enabled application,
//     nobody assigned, and a migration note;
//   - a published route that already has its application (r2) keeps the same
//     application, its assignment, and gets no note;
//   - a generic route with no application (r3) stays unmarked and unlinked;
//   - a published route whose tile was written unlinked (r4) is linked, keeps
//     its assignment, and gains the group its legacy allowed_groups named;
//   - rolling back to 271 removes the column and leaves the applications, and
//     applying 272 again on that state creates nothing and grants nothing.
func TestV272LinksEveryPublishedRouteToAnApplication(t *testing.T) {
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	pool := db.Pool
	for _, stmt := range []string{"DROP SCHEMA public CASCADE", "CREATE SCHEMA public"} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("reset schema (%s): %v", stmt, err)
		}
	}
	m := migrations.NewMigrator(pool.Raw(), zap.NewNop())
	if err := m.MigrateTo(ctx, 271); err != nil {
		t.Fatalf("migrate to 271: %v", err)
	}
	scalar := func(q string, args ...interface{}) string {
		t.Helper()
		var v string
		if err := pool.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return v
	}
	count := func(q string, args ...interface{}) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return n
	}
	org := "00000000-0000-0000-0000-000000000010" // seeded by v025
	sfx := fmt.Sprint(time.Now().UnixNano())
	host := func(name string) string { return name + "-" + sfx + ".example.test" }

	publishedRoute := func(name string) string {
		t.Helper()
		return scalar(`INSERT INTO proxy_routes (org_id, name, description, from_url, to_url, require_auth)
			VALUES ($1::uuid, $2, $3, $4, 'http://127.0.0.1:9/', true) RETURNING id::text`,
			org, name+"-"+sfx, `Published app "`+name+`"`, "https://"+host(name))
	}
	r1 := publishedRoute("one")
	scalar(`INSERT INTO published_apps (name, target_url, org_id, public_host) VALUES ($1, 'http://127.0.0.1:9/', $2::uuid, $3) RETURNING id::text`,
		"one-"+sfx, org, host("one"))

	r2 := publishedRoute("two")
	app2 := scalar(`INSERT INTO applications (client_id, name, type, enabled, route_id, org_id)
		VALUES ('proxy-app-' || $1, 'two', 'proxy', true, $1::uuid, $2::uuid) RETURNING id::text`, r2, org)

	r3 := scalar(`INSERT INTO proxy_routes (org_id, name, description, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, 'a generic route', $3, 'http://127.0.0.1:9/', true) RETURNING id::text`,
		org, "three-"+sfx, "https://"+host("three"))

	group := "ops-" + sfx
	scalar(`INSERT INTO groups (name, org_id) VALUES ($1, $2::uuid) RETURNING id::text`, group, org)
	r4 := scalar(`INSERT INTO proxy_routes (org_id, name, description, from_url, to_url, require_auth, allowed_groups)
		VALUES ($1::uuid, $2, $3, $4, 'http://127.0.0.1:9/', true, $5::jsonb) RETURNING id::text`,
		org, "four-"+sfx, `Published app "four"`, "https://"+host("four"), `["`+group+`"]`)
	// The tile an administrator's route edit wrote: unlinked, with a user on it.
	tile4 := scalar(`INSERT INTO applications (client_id, name, type, enabled, org_id)
		VALUES ('proxy-app-' || $1, 'four', 'proxy', true, $2::uuid) RETURNING id::text`, r4, org)

	// No published_apps row for five: its record is gone.
	r5 := publishedRoute("five")

	user := scalar(`INSERT INTO users (org_id, username, email, enabled) VALUES ($1::uuid, $2, $3, true) RETURNING id::text`,
		org, "v272-"+sfx, "v272-"+sfx+"@example.test")
	for _, app := range []string{app2, tile4} {
		if _, err := pool.Exec(ctx, `INSERT INTO user_application_assignments (user_id, application_id, org_id)
			VALUES ($1::uuid, $2::uuid, $3::uuid)`, user, app, org); err != nil {
			t.Fatalf("seed assignment: %v", err)
		}
	}

	if err := m.MigrateTo(ctx, 272); err != nil {
		t.Fatalf("migrate to 272: %v", err)
	}

	appOf := func(route string) string {
		t.Helper()
		return scalar(`SELECT COALESCE((SELECT id::text FROM applications WHERE route_id = $1::uuid AND enabled ORDER BY id LIMIT 1), '')`, route)
	}
	assigned := func(app string) int {
		t.Helper()
		return count(`SELECT COUNT(*) FROM user_application_assignments WHERE application_id = $1::uuid`, app)
	}
	noted := func(app string) int {
		t.Helper()
		return count(`SELECT COUNT(*) FROM migration_notes WHERE migration = 272 AND subject = 'application:' || $1`, app)
	}

	for name, route := range map[string]string{"one-click route": r1, "route whose app record is gone": r5} {
		app := appOf(route)
		if app == "" {
			t.Errorf("%s: no enabled application was linked", name)
			continue
		}
		if n := assigned(app); n != 0 {
			t.Errorf("%s: %d people assigned after the migration, want nobody", name, n)
		}
		if noted(app) != 1 {
			t.Errorf("%s: no migration note for the linked application", name)
		}
	}
	if appOf(r2) != app2 {
		t.Errorf("a route that had its application was relinked: now %q, was %q", appOf(r2), app2)
	}
	if assigned(app2) != 1 {
		t.Errorf("the existing assignment on a linked application was changed")
	}
	if noted(app2) != 0 {
		t.Errorf("a route that already had its application got a migration note")
	}
	if got := scalar(`SELECT requires_application::text FROM proxy_routes WHERE id = $1::uuid`, r3); got != "false" {
		t.Errorf("a generic route is marked requires_application=%s", got)
	}
	if appOf(r3) != "" {
		t.Errorf("a generic route was given an application")
	}
	if appOf(r4) != tile4 {
		t.Errorf("the unlinked tile was not linked to its route: got %q, want %q", appOf(r4), tile4)
	}
	if assigned(tile4) != 1 {
		t.Errorf("the existing assignment on the linked tile was changed")
	}
	if n := count(`SELECT COUNT(*) FROM group_application_assignments g
		JOIN groups gr ON gr.id = g.group_id WHERE g.application_id = $1::uuid AND gr.name = $2`, tile4, group); n != 1 {
		t.Errorf("the group the route's allowed_groups named was not assigned to the linked tile (%d)", n)
	}

	// Rolling back removes the column and keeps the applications; the next
	// 272 finds nothing unlinked, so it creates no note and grants no group.
	appsBefore := count(`SELECT COUNT(*) FROM applications WHERE route_id IS NOT NULL`)
	if err := m.RollbackTo(ctx, 271); err != nil {
		t.Fatalf("roll back to 271: %v", err)
	}
	if n := count(`SELECT COUNT(*) FROM information_schema.columns
		WHERE table_name = 'proxy_routes' AND column_name = 'requires_application'`); n != 0 {
		t.Errorf("rolling back left requires_application in place")
	}
	if n := count(`SELECT COUNT(*) FROM applications WHERE route_id IS NOT NULL`); n != appsBefore {
		t.Errorf("rolling back changed the applications: %d, was %d", n, appsBefore)
	}
	if err := m.MigrateTo(ctx, 272); err != nil {
		t.Fatalf("migrate to 272 again: %v", err)
	}
	if n := count(`SELECT COUNT(*) FROM applications WHERE route_id IS NOT NULL`); n != appsBefore {
		t.Errorf("applying 272 again created applications: %d, was %d", n, appsBefore)
	}
	// The rollback removed the notes of the first run; the second run finds
	// every route linked and so writes none.
	if n := count(`SELECT COUNT(*) FROM migration_notes WHERE migration = 272`); n != 0 {
		t.Errorf("applying 272 again wrote %d migration notes, want none", n)
	}
	if n := count(`SELECT COUNT(*) FROM group_application_assignments WHERE application_id = $1::uuid`, tile4); n != 1 {
		t.Errorf("applying 272 again changed the group assignments on the linked tile: %d", n)
	}
}
