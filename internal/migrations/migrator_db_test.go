package migrations

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/testsupport"
)

// scratchMigrator returns a function that makes runners on one empty database,
// each with a pool of its own, as separate processes have.
func scratchMigrator(t *testing.T) func() *Migrator {
	t.Helper()
	dsn, ok := testsupport.ScratchDatabase(t)
	if !ok {
		dsn = containerDSN(t)
	}
	return func() *Migrator {
		pool, err := pgxpool.New(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		return NewMigrator(pool, zap.NewNop())
	}
}

// containerDSN starts a PostgreSQL for the test, where none is given.
func containerDSN(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	c := testsupport.RunOrSkip(t, "postgres:16-alpine", func() (testcontainers.Container, error) {
		return testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
			ContainerRequest: testcontainers.ContainerRequest{
				Image:        "postgres:16-alpine",
				ExposedPorts: []string{"5432/tcp"},
				Env:          map[string]string{"POSTGRES_USER": "test", "POSTGRES_PASSWORD": "test", "POSTGRES_DB": "testdb"},
				WaitingFor: wait.ForLog("database system is ready to accept connections").
					WithOccurrence(2).WithStartupTimeout(60 * time.Second),
			},
			Started: true,
		})
	})
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	addr, err := c.PortEndpoint(ctx, "5432/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	return "postgres://test:test@" + addr + "/testdb?sslmode=disable"
}

func ask[V any](t *testing.T, m *Migrator, q string) (v V) {
	t.Helper()
	if err := m.db.QueryRow(context.Background(), q).Scan(&v); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return v
}

// The migrate job and several services start together on an empty database.
// All of them end well and every migration ran once: a second run of one fails
// on its record's primary key.
func TestRunnersThatStartTogetherAllSucceed(t *testing.T) {
	runner := scratchMigrator(t)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		m := runner()
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = m.Migrate(context.Background()) }()
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("runner %d: %v", i, err)
		}
	}
	if got, want := ask[int](t, runner(), "SELECT count(*) FROM schema_migrations"), len(All()); got != want {
		t.Errorf("%d migrations recorded, want %d", got, want)
	}
}

// A migration is there and recorded, or neither. The record is refused here by
// a name longer than its column.
func TestAMigrationThatCannotBeRecordedIsNotApplied(t *testing.T) {
	m, ctx := scratchMigrator(t)(), context.Background()
	if err := m.ensureSchemaTable(ctx); err != nil {
		t.Fatal(err)
	}
	mig := &Migration{Version: 9001, Name: strings.Repeat("n", 300), UpSQL: "CREATE TABLE half_done (id int);", DownSQL: "DROP TABLE half_done;"}
	if _, err := m.applyMigration(ctx, mig); err == nil {
		t.Fatal("a migration whose record was refused reported success")
	}
	if ask[bool](t, m, "SELECT to_regclass('half_done') IS NOT NULL") {
		t.Fatal("the migration is applied and not recorded; the next run would fail on it")
	}

	mig.Name = "fits"
	if due, err := m.applyMigration(ctx, mig); err != nil || !due {
		t.Fatalf("due=%v err=%v", due, err)
	}
	if due, err := m.applyMigration(ctx, mig); err != nil || due {
		t.Fatalf("a recorded migration ran again: due=%v err=%v", due, err)
	}
	// Down and its record go together too, and a second down is not run.
	for i := 0; i < 2; i++ {
		if err := m.rollbackMigration(ctx, mig); err != nil {
			t.Fatalf("rollback %d: %v", i, err)
		}
	}
	if n := ask[int](t, m, "SELECT count(*) FROM schema_migrations"); n != 0 {
		t.Errorf("%d records left after the rollback", n)
	}
}

// The lock lasts as long as its holder's connection: held however long the
// holder takes, free as soon as the holder is gone.
func TestTheLockEndsWithItsHolder(t *testing.T) {
	runner := scratchMigrator(t)
	holder, next, ctx := runner(), runner(), context.Background()
	tx, err := holder.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // gives the connection back to the pool
	if err := holder.acquireLock(ctx, tx); err != nil {
		t.Fatal(err)
	}
	free := func() (got bool) {
		err := pgx.BeginFunc(ctx, next.db, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", advisoryLockKey).Scan(&got)
		})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if free() {
		t.Fatal("two runners hold the lock")
	}
	_ = tx.Conn().Close(ctx) // the holder's process died
	if err := next.ensureSchemaTable(ctx); err != nil {
		t.Fatalf("the lock outlived its holder: %v", err)
	}
}

// Postgres reads the text, so a dollar quote may start anywhere, and an error
// names its line.
func TestPostgresSplitsTheStatements(t *testing.T) {
	m, ctx := scratchMigrator(t)(), context.Background()
	if err := m.ensureSchemaTable(ctx); err != nil {
		t.Fatal(err)
	}
	_, err := m.applyMigration(ctx, &Migration{Version: 9001, Name: "block", UpSQL: `CREATE TABLE a (id int);
DO $$ BEGIN
  INSERT INTO a VALUES (1);
  INSERT INTO a VALUES (2);
END $$; INSERT INTO a VALUES (3);`})
	if err != nil {
		t.Fatal(err)
	}
	if n := ask[int](t, m, "SELECT count(*) FROM a"); n != 3 {
		t.Errorf("%d rows, want 3", n)
	}
	_, err = m.applyMigration(ctx, &Migration{Version: 9002, Name: "typo", UpSQL: "SELECT 1;\n-- ü\nSELEC 2;"})
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error does not name line 3: %v", err)
	}
}

func TestAConcurrentIndexNeedsNoTransaction(t *testing.T) {
	m, ctx := scratchMigrator(t)(), context.Background()
	if err := m.ensureSchemaTable(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.applyMigration(ctx, &Migration{Version: 9001, Name: "t", UpSQL: "CREATE TABLE a (id int);"}); err != nil {
		t.Fatal(err)
	}
	idx := &Migration{Version: 9002, Name: "idx",
		UpSQL:   "DROP INDEX CONCURRENTLY IF EXISTS a_id;\nCREATE INDEX CONCURRENTLY a_id ON a (id);",
		DownSQL: "DROP INDEX CONCURRENTLY IF EXISTS a_id;"}
	if _, err := m.applyMigration(ctx, idx); err == nil {
		t.Fatal("built concurrently inside a transaction?")
	}
	idx.NoTransaction = true
	if _, err := m.applyMigration(ctx, idx); err != nil {
		t.Fatal(err)
	}
	if !ask[bool](t, m, "SELECT indisvalid FROM pg_index WHERE indexrelid = 'a_id'::regclass") {
		t.Error("the index is not valid")
	}
	if err := m.rollbackMigration(ctx, idx); err != nil {
		t.Fatal(err)
	}
}
