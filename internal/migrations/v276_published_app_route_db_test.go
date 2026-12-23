package migrations_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV276LinksAPublishedRouteOnlyWhereOneApplicationCanClaimIt applies 275,
// seeds published routes, applies 276 and checks the links: a route on an
// application's public host and a route a discovered path points at are linked;
// a hand-made route on a public host and a route two applications could claim
// are not. Rolling back and applying again gives the same links.
func TestV276LinksAPublishedRouteOnlyWhereOneApplicationCanClaimIt(t *testing.T) {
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
	if err := m.MigrateTo(ctx, 275); err != nil {
		t.Fatalf("migrate to 275: %v", err)
	}
	scalar := func(q string, args ...interface{}) string {
		t.Helper()
		var v string
		if err := pool.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return v
	}
	org := "00000000-0000-0000-0000-000000000010"
	sfx := fmt.Sprint(time.Now().UnixNano())
	host := func(name string) string { return name + "-" + sfx + ".example.test" }
	app := func(name, publicHost string) string {
		return scalar(`INSERT INTO published_apps (name, target_url, org_id, public_host)
			VALUES ($1, 'http://app.internal.example/', $2::uuid, $3) RETURNING id::text`, name, org, publicHost)
	}
	route := func(name, description, fromURL string) string {
		return scalar(`INSERT INTO proxy_routes (org_id, name, description, from_url, to_url, require_auth, requires_application)
			VALUES ($1::uuid, $2, $3, $4, 'http://app.internal.example/', true, true) RETURNING id::text`,
			org, name, description, fromURL)
	}

	oneApp := app("one-"+sfx, host("one"))
	one := route("renamed-by-the-operator", `Published app "one-`+sfx+`"`, "https://"+host("one"))

	app("two-"+sfx, host("two"))
	manual := route("hand-made-"+sfx, "a generic route", "https://"+host("two"))

	app("twin-"+sfx, host("twin"))
	app("twin-"+sfx, host("twin"))
	twin := route("twin-"+sfx, "", "https://"+host("twin"))

	pathApp := app("paths-"+sfx, "")
	path := route("paths-"+sfx+"/admin", "", "https://"+host("paths")+"/admin")
	scalar(`INSERT INTO discovered_paths (app_id, path, classification, published, route_id, org_id)
		VALUES ($1::uuid, '/admin', 'protected', true, $2::uuid, $3::uuid) RETURNING id::text`, pathApp, path, org)

	check := func(what string) {
		t.Helper()
		for _, c := range []struct{ name, route, want string }{
			{"route on the public host", one, oneApp},
			{"hand-made route on a public host", manual, ""},
			{"route two applications could claim", twin, ""},
			{"route a discovered path points at", path, pathApp},
		} {
			if got := scalar(`SELECT COALESCE(published_app_id::text, '') FROM proxy_routes WHERE id = $1::uuid`, c.route); got != c.want {
				t.Errorf("%s, %s: published_app_id %q, want %q", what, c.name, got, c.want)
			}
		}
	}
	if err := m.MigrateTo(ctx, 276); err != nil {
		t.Fatalf("migrate to 276: %v", err)
	}
	check("after 276")
	if err := m.RollbackTo(ctx, 275); err != nil {
		t.Fatalf("roll back to 275: %v", err)
	}
	if got := scalar(`SELECT COUNT(*)::text FROM information_schema.columns
		WHERE table_name = 'proxy_routes' AND column_name = 'published_app_id'`); got != "0" {
		t.Fatalf("the column stayed after the rollback")
	}
	if err := m.MigrateTo(ctx, 276); err != nil {
		t.Fatalf("apply 276 again: %v", err)
	}
	check("after re-applying")
}
