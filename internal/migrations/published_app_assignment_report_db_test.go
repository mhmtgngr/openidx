package migrations_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// The query the upgrade notes hand an operator runs on the schema before
// migration 272 and names every published route with what it will admit.
func TestThePublishedAppAssignmentReportRunsBeforeTheUpgrade(t *testing.T) {
	query, err := os.ReadFile("../../scripts/sql/published-app-assignment-report.sql")
	if err != nil {
		t.Fatal(err)
	}
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	pool := db.Pool
	for _, stmt := range []string{"DROP SCHEMA public CASCADE", "CREATE SCHEMA public"} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatalf("reset schema (%s): %v", stmt, err)
		}
	}
	if err := migrations.NewMigrator(pool.Raw(), zap.NewNop()).MigrateTo(ctx, 271); err != nil {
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
	org := "00000000-0000-0000-0000-000000000010" // seeded by v025
	sfx := fmt.Sprint(time.Now().UnixNano())
	route := func(name, description string) string {
		t.Helper()
		return scalar(`INSERT INTO proxy_routes (org_id, name, description, from_url, to_url, require_auth)
			VALUES ($1::uuid, $2, $3, $4, 'http://127.0.0.1:9/', true) RETURNING id::text`,
			org, name+"-"+sfx, description, "https://"+name+"-"+sfx+".example.test")
	}
	assigned := route("assigned", `Published app "assigned"`)
	app := scalar(`INSERT INTO applications (client_id, name, type, enabled, route_id, org_id)
		VALUES ('proxy-app-' || $1, 'assigned', 'proxy', true, $1::uuid, $2::uuid) RETURNING id::text`, assigned, org)
	user := scalar(`INSERT INTO users (org_id, username, email, enabled) VALUES ($1::uuid, $2, $3, true) RETURNING id::text`,
		org, "report-"+sfx, "report-"+sfx+"@example.test")
	scalar(`INSERT INTO user_application_assignments (user_id, application_id, org_id)
		VALUES ($1::uuid, $2::uuid, $3::uuid) RETURNING user_id::text`, user, app, org)
	nobody := route("nobody", `Published app "nobody"`)
	// A published route with sign-in switched off asks for it after the upgrade.
	scalar(`UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid RETURNING id::text`, nobody)
	handMade := route("handmade", "a generic route")
	// A published route with no application whose own groups and roles the
	// upgrade carries over.
	group := "ops-" + sfx
	scalar(`INSERT INTO groups (name, org_id) VALUES ($1, $2::uuid) RETURNING id::text`, group, org)
	carried := route("carried", `Published app "carried"`)
	scalar(`UPDATE proxy_routes SET allowed_groups = $2::jsonb, allowed_roles = '["auditor"]'::jsonb WHERE id = $1::uuid RETURNING id::text`,
		carried, `["`+group+`"]`)

	// A row with no require_auth value asks for sign-in, so it is not 'off'.
	empty := route("zempty", `Published app "zempty"`)
	scalar(`UPDATE proxy_routes SET require_auth = NULL, enabled = NULL WHERE id = $1::uuid RETURNING id::text`, empty)

	// The file holds more than one statement; the last one is the report.
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	results, err := conn.Conn().PgConn().Exec(ctx, string(query)).ReadAll()
	if err != nil {
		t.Fatalf("the report query: %v", err)
	}
	report := results[len(results)-1]
	got, signIn := map[string]string{}, map[string]string{}
	for _, row := range report.Rows {
		col := map[string]string{}
		for i, f := range report.FieldDescriptions {
			col[f.Name] = string(row[i])
		}
		got[col["route_id"]] = col["application"] + "/" + col["people"] + "/" + col["groups"] + "/" + col["roles"]
		if col["route_enabled"] == "" {
			t.Errorf("route %s: route_enabled is empty", col["route_id"])
		}
		signIn[col["route_id"]] = col["sign_in_today"]
	}
	for id, want := range map[string]string{
		assigned: "linked/1/0/",
		nobody:   "created by the upgrade/0/0/",
		carried:  "created by the upgrade/0/1/auditor",
	} {
		if got[id] != want {
			t.Errorf("route %s: %q, want %q", id, got[id], want)
		}
	}
	for id, want := range map[string]string{assigned: "required", nobody: "off", empty: "required"} {
		if signIn[id] != want {
			t.Errorf("route %s: sign_in_today %q, want %q", id, signIn[id], want)
		}
	}
	if row, ok := got[handMade]; ok {
		t.Errorf("a hand-made route is listed: %q", row)
	}
	if len(report.Rows) > 0 && string(report.Rows[0][1]) != nobody {
		t.Errorf("the route nobody can open is not listed first")
	}
}
