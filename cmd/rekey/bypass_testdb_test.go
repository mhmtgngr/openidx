package main

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openidx/openidx/internal/common/testsupport"
	"github.com/stretchr/testify/require"
)

// This binary rewrites every tenant's encrypted columns. A role that row-level
// security applies to does not fail at that: it sees no rows, so it would report
// a successful rekey of nothing, and the next rotation would retire a key that
// still seals live data. canSeeEveryTenant turns that into a refusal. What a
// role is exempt from is a fact about PostgreSQL, so this needs a real server.
func rekeyProbePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := testsupport.PostgresDSN()
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN not set; skipping the rekey bypass check (it needs a real Postgres)")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	require.NoError(t, pool.Ping(context.Background()))

	var exempt bool
	require.NoError(t, pool.QueryRow(context.Background(),
		"SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user").Scan(&exempt))
	require.False(t, exempt,
		"TEST_POSTGRES_DSN connects as a role that is exempt from row-level security; against that role this "+
			"check answers true whatever the setting says, and the test would be measuring nothing")
	return pool
}

func TestARekeyThatCannotSeeAcrossTenantsIsDetected(t *testing.T) {
	pool := rekeyProbePool(t)
	ctx := context.Background()

	// A plain pool, no bypass anywhere: exactly the state the old code would
	// have proceeded from, and reported a successful rekey of nothing.
	require.False(t, canSeeEveryTenant(ctx, pool),
		"a connection with no tenant scope and no bypass was reported as able to see every tenant")
}

// The setting app.bypass_rls is no evidence. Any session may set it, and since
// migration 231 the policies do not look at it. Accepting it is how a rekey as
// openidx_app came to report success over rows it could not see.
func TestTheBypassSettingDoesNotPassForSeeingEveryTenant(t *testing.T) {
	rekeyProbePool(t)
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(testsupport.PostgresDSN())
	require.NoError(t, err)
	cfg.ConnConfig.RuntimeParams["app.bypass_rls"] = "on"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	require.False(t, canSeeEveryTenant(ctx, pool), "a role under row-level security passed because it had set app.bypass_rls")
}

func TestAnExemptRoleSeesEveryTenant(t *testing.T) {
	dsn := os.Getenv("TEST_POSTGRES_SUPERUSER_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_SUPERUSER_DSN not set")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	require.True(t, canSeeEveryTenant(context.Background(), pool))
}

func TestTheBypassAddressComesFirst(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://app")
	t.Setenv("DATABASE_BYPASS_URL", "")
	require.Equal(t, "postgres://app", defaultDatabaseURL())
	t.Setenv("DATABASE_BYPASS_URL", "postgres://bypass")
	require.Equal(t, "postgres://bypass", defaultDatabaseURL())
}
