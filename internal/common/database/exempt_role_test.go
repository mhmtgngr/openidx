package database

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/testsupport"
)

// Every role is judged by what Postgres says about it, so the test creates the
// three that matter and one that may start.
func TestAServiceRefusesARoleThatRLSDoesNotApplyTo(t *testing.T) {
	ctx := context.Background()
	dsn, ok := testsupport.ScratchDatabase(t)
	if !ok {
		container := startPostgresOrSkip(t, ctx)
		defer func() { _ = container.Terminate(ctx) }()
		addr, err := container.PortEndpoint(ctx, "5432/tcp", "")
		if err != nil {
			t.Fatal(err)
		}
		dsn = "postgres://test:test@" + addr + "/testdb?sslmode=disable"
	}
	t.Setenv("DATABASE_BYPASS_URL", "")
	t.Setenv("DATABASE_READ_URL", "")
	db, err := NewPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var super bool
	if err := db.Pool.Raw().QueryRow(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super); err != nil {
		t.Fatal(err)
	}
	if !super {
		t.Skip("needs a superuser to become other roles")
	}
	if err := db.RefuseExemptRole(ctx); err == nil || !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Errorf("a superuser connection was accepted: %v", err)
	}
	for role, attr := range map[string]string{"openidx_t_plain": "NOBYPASSRLS", "openidx_t_exempt": "BYPASSRLS"} {
		if _, err := db.Pool.Raw().Exec(ctx, `DROP ROLE IF EXISTS `+role); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Pool.Raw().Exec(ctx, `CREATE ROLE `+role+` NOSUPERUSER `+attr); err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = db.Pool.Raw().Exec(ctx, `RESET ROLE; DROP ROLE `+role) }()
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		as, err := NewPostgres(dsn + sep + "role=" + role)
		if err != nil {
			t.Fatal(err)
		}
		if err := as.RefuseExemptRole(ctx); (err != nil) != (attr == "BYPASSRLS") {
			t.Errorf("%s: %v", attr, err)
		}
		as.Close()
	}
}

// A service that opens its database and does not ask runs without tenant
// isolation and says nothing.
func TestEveryServiceAsksForAnExemptRole(t *testing.T) {
	mains, err := filepath.Glob("../../../cmd/*/main.go")
	if err != nil {
		t.Fatal(err)
	}
	services := 0
	for _, f := range mains {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), "database.NewPostgres(cfg.DatabaseURL") {
			continue
		}
		services++
		if !strings.Contains(string(src), "db.RefuseExemptRole(") {
			t.Errorf("%s does not call RefuseExemptRole", f)
		}
	}
	if services < 8 {
		t.Fatalf("found %d services, expected at least 8", services)
	}
}
