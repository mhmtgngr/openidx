// Package migrations provides database schema migration support for OpenIDX
package migrations

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"
)

// Migration represents a single database migration
type Migration struct {
	Version     int
	Name        string
	Description string
	UpSQL       string
	DownSQL     string

	// NoTransaction runs the statements one by one outside a transaction, for
	// what Postgres refuses inside one, such as CREATE INDEX CONCURRENTLY. A
	// failure half-way leaves the earlier statements in place and the migration
	// unrecorded, so each must be safe to run again: DROP INDEX CONCURRENTLY IF
	// EXISTS first, since a failed build leaves an invalid index behind.
	NoTransaction bool
}

// Migrator handles database migrations
type Migrator struct {
	db     *pgxpool.Pool
	logger *zap.Logger
	dir    string // Optional: directory to load migrations from (instead of embed)
}

// NewMigrator creates a new migration runner
func NewMigrator(db *pgxpool.Pool, logger *zap.Logger) *Migrator {
	return &Migrator{
		db:     db,
		logger: logger,
	}
}

// SetDir sets the directory to load migrations from (for testing/local development)
func (m *Migrator) SetDir(dir string) {
	m.dir = dir
}

// ensureSchemaTable creates the schema_migrations table if it doesn't exist.
// Under the lock: two runners creating it at once can fail in the catalog
// despite IF NOT EXISTS.
func (m *Migrator) ensureSchemaTable(ctx context.Context) error {
	return m.locked(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			applied_at TIMESTAMP WITH TIME ZONE NOT NULL,
			duration_ms INTEGER
		)`)
		return err
	})
}

// getCurrentVersion returns the currently applied migration version
func (m *Migrator) getCurrentVersion(ctx context.Context) (int, error) {
	err := m.ensureSchemaTable(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to ensure schema table: %w", err)
	}

	var version int
	err = m.db.QueryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&version)
	if err != nil {
		return 0, fmt.Errorf("failed to get current version: %w", err)
	}
	return version, nil
}

// getAppliedMigrations returns all applied migrations
func (m *Migrator) getAppliedMigrations(ctx context.Context) (map[int]bool, error) {
	err := m.ensureSchemaTable(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to ensure schema table: %w", err)
	}

	rows, err := m.db.Query(ctx, "SELECT version FROM schema_migrations ORDER BY version")
	if err != nil {
		return nil, fmt.Errorf("failed to query applied migrations: %w", err)
	}
	defer rows.Close()

	applied := make(map[int]bool)
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			return nil, fmt.Errorf("failed to scan version: %w", err)
		}
		applied[version] = true
	}
	return applied, rows.Err()
}

// advisoryLockKey names the migrators' lock in the database's advisory lock
// space ("openidx" in ASCII).
const advisoryLockKey int64 = 0x6f70656e696478

// locked runs fn in a transaction that holds the migrators' lock. Postgres
// releases the lock when the transaction ends, however it ends, so a runner that
// died leaves nothing behind and a slow one cannot have its lock taken away. A
// transaction-level lock also works through a transaction pooler.
//
// Every migration is one such transaction. Runners that start together take
// turns, and each looks again, inside, whether its migration is still due.
func (m *Migrator) locked(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := m.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)
	if err := m.acquireLock(ctx, tx); err != nil {
		return fmt.Errorf("failed to acquire migration lock: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// isApplied reports, in the transaction that holds the lock, whether a version
// is recorded.
func isApplied(ctx context.Context, tx pgx.Tx, version int) (applied bool, err error) {
	err = tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)", version).Scan(&applied)
	return applied, err
}

// lockAcquireTimeout bounds the wait for one migration of another runner. The
// migrate job and several services come up against the same database together,
// so waiting is ordinary; a stuck runner still has to fail the others in time.
const lockAcquireTimeout = "30s"

// acquireLock takes the migrators' lock for tx, in turn with the other runners.
func (m *Migrator) acquireLock(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, "SET LOCAL lock_timeout = '"+lockAcquireTimeout+"'"); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", advisoryLockKey)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "55P03" { // lock_not_available
		return fmt.Errorf("another process has held it for %s: %w", lockAcquireTimeout, err)
	}
	if err != nil {
		return err
	}
	// The migration's own statements wait as long as they are configured to.
	_, err = tx.Exec(ctx, "SET LOCAL lock_timeout TO DEFAULT")
	return err
}

// Migrate runs all pending migrations
func (m *Migrator) Migrate(ctx context.Context) error {
	return m.MigrateTo(ctx, -1)
}

// MigrateTo runs migrations up to the specified version (-1 for all)
func (m *Migrator) MigrateTo(ctx context.Context, targetVersion int) error {
	// Get all available migrations
	migrations, err := m.LoadMigrations()
	if err != nil {
		return fmt.Errorf("failed to load migrations: %w", err)
	}

	// Get applied migrations
	applied, err := m.getAppliedMigrations(ctx)
	if err != nil {
		return fmt.Errorf("failed to get applied migrations: %w", err)
	}

	// Filter pending migrations
	var pending []*Migration
	for _, mig := range migrations {
		if !applied[mig.Version] {
			if targetVersion == -1 || mig.Version <= targetVersion {
				pending = append(pending, mig)
			}
		}
	}

	if len(pending) == 0 {
		m.logger.Info("No pending migrations to apply")
		return nil
	}

	m.logger.Info("Starting migration", zap.Int("pending", len(pending)))

	// Apply migrations in order
	for _, mig := range pending {
		start := time.Now()
		m.logger.Info("Applying migration",
			zap.Int("version", mig.Version),
			zap.String("name", mig.Name))

		due, err := m.applyMigration(ctx, mig)
		if err != nil {
			return fmt.Errorf("migration %d (%s) failed: %w", mig.Version, mig.Name, err)
		}
		if !due {
			m.logger.Info("Migration was applied by another process", zap.Int("version", mig.Version))
			continue
		}

		duration := time.Since(start)
		m.logger.Info("Migration applied successfully",
			zap.Int("version", mig.Version),
			zap.Duration("duration", duration))
	}

	m.logger.Info("All migrations applied successfully", zap.Int("count", len(pending)))
	return nil
}

// bypassRLSInTx makes the migration transaction exempt from the v37 RLS belt.
//
// The belt's policies read `current_setting('app.bypass_rls', true) = 'on' OR
// org_id = current_setting('app.org_id', ...)`, and the tables carry FORCE ROW
// LEVEL SECURITY precisely so the OWNER is subject to them too. A migration is
// cross-org by definition — v84 seeds an OAuth client, v138 backfills nine
// tables — so with neither GUC set the policy is fail-closed and the seed dies
// with 42501, "new row violates row-level security policy".
//
// It never showed up because every environment that ran migrations connected as
// a superuser: docker-compose, the CI harness and the test databases all use
// `postgres`, which has BYPASSRLS and is exempt before any policy is consulted.
// The bundled Helm data plane is the first deployment where the migration Job
// connects as the plain database owner the subchart creates, and it is the one
// an operator gets from `helm install`.
//
// SET LOCAL, so the setting lasts exactly as long as this transaction and
// cannot escape onto a pooled connection that a request later checks out. The
// per-request hook in internal/common/database sets both GUCs from orgctx at
// checkout; this overrides only within the migration's own transaction.
func bypassRLSInTx(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SET LOCAL app.bypass_rls = 'on'`); err != nil {
		return fmt.Errorf("enable RLS bypass for migration transaction: %w", err)
	}
	return nil
}

// applyMigration runs a migration that is still due and records it, in one
// transaction: it is there and recorded, or neither. It reports whether it was
// due.
func (m *Migrator) applyMigration(ctx context.Context, mig *Migration) (due bool, err error) {
	start := time.Now()
	err = m.locked(ctx, func(tx pgx.Tx) error {
		applied, err := isApplied(ctx, tx, mig.Version)
		if err != nil || applied {
			return err
		}
		due = true
		if mig.NoTransaction {
			err = m.execOutside(ctx, tx, mig.UpSQL)
		} else {
			err = execInTx(ctx, tx, mig.UpSQL)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO schema_migrations (version, name, description, applied_at, duration_ms)
			VALUES ($1, $2, $3, $4, $5)`,
			mig.Version, mig.Name, mig.Description, time.Now(), int(time.Since(start).Milliseconds()))
		return err
	})
	return due, err
}

// execInTx hands the whole text to Postgres, which knows where a statement ends.
func execInTx(ctx context.Context, tx pgx.Tx, sql string) error {
	if err := bypassRLSInTx(ctx, tx); err != nil {
		return err
	}
	_, err := tx.Conn().PgConn().Exec(ctx, sql).ReadAll()
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Position > 0 {
		before := []rune(sql)
		if n := int(pgErr.Position) - 1; n < len(before) {
			before = before[:n]
		}
		return fmt.Errorf("line %d: %w", 1+strings.Count(string(before), "\n"), err)
	}
	return err
}

// execOutside runs the statements of a NoTransaction migration one by one on a
// connection of their own, while the caller's transaction holds the lock.
func (m *Migrator) execOutside(ctx context.Context, lock pgx.Tx, sql string) error {
	// The last query's portal keeps its snapshot until the next one, and CREATE
	// INDEX CONCURRENTLY waits for every older snapshot: it would wait for us. A
	// simple query leaves no portal.
	if _, err := lock.Conn().PgConn().Exec(ctx, "SELECT 1").ReadAll(); err != nil {
		return err
	}
	conn, err := m.db.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	for _, stmt := range m.splitSQL(sql) {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := conn.Exec(ctx, stmt); err != nil {
			return fmt.Errorf("statement failed: %s\nerror: %w", stmt, err)
		}
	}
	return nil
}

// Rollback rolls back the most recent migration
func (m *Migrator) Rollback(ctx context.Context) error {
	return m.RollbackTo(ctx, -1)
}

// RollbackTo rolls back migrations to the specified version (-1 for one step back)
func (m *Migrator) RollbackTo(ctx context.Context, targetVersion int) error {
	// Get current version
	current, err := m.getCurrentVersion(ctx)
	if err != nil {
		return fmt.Errorf("failed to get current version: %w", err)
	}

	if current == 0 {
		m.logger.Info("No migrations to rollback")
		return nil
	}

	// Load all migrations
	migrations, err := m.LoadMigrations()
	if err != nil {
		return fmt.Errorf("failed to load migrations: %w", err)
	}

	// Determine which migrations to rollback
	var toRollback []*Migration
	for _, mig := range migrations {
		if mig.Version > current {
			continue
		}
		if targetVersion == -1 {
			// Rollback one migration (the current one)
			if mig.Version == current {
				toRollback = append(toRollback, mig)
				break
			}
		} else {
			// Rollback to target version
			if mig.Version > targetVersion {
				toRollback = append(toRollback, mig)
			}
		}
	}

	// Reverse order for rollback
	sort.Slice(toRollback, func(i, j int) bool {
		return toRollback[i].Version > toRollback[j].Version
	})

	if len(toRollback) == 0 {
		m.logger.Info("No migrations to rollback")
		return nil
	}

	m.logger.Info("Rolling back migrations", zap.Int("count", len(toRollback)))

	// Rollback migrations
	for _, mig := range toRollback {
		m.logger.Info("Rolling back migration",
			zap.Int("version", mig.Version),
			zap.String("name", mig.Name))

		if err := m.rollbackMigration(ctx, mig); err != nil {
			return fmt.Errorf("rollback of migration %d (%s) failed: %w", mig.Version, mig.Name, err)
		}

		m.logger.Info("Migration rolled back successfully", zap.Int("version", mig.Version))
	}

	m.logger.Info("Rollback completed", zap.Int("count", len(toRollback)))
	return nil
}

// rollbackMigration runs a recorded migration's down text and removes the record,
// in one transaction. One that is not recorded is left alone.
func (m *Migrator) rollbackMigration(ctx context.Context, mig *Migration) error {
	return m.locked(ctx, func(tx pgx.Tx) error {
		applied, err := isApplied(ctx, tx, mig.Version)
		if err != nil || !applied {
			return err
		}
		if mig.NoTransaction {
			err = m.execOutside(ctx, tx, mig.DownSQL)
		} else {
			err = execInTx(ctx, tx, mig.DownSQL)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM schema_migrations WHERE version = $1", mig.Version)
		return err
	})
}

// Status returns the current migration status
func (m *Migrator) Status(ctx context.Context) (*Status, error) {
	status := &Status{
		CurrentVersion: 0,
		Migrations:     []*MigrationStatus{},
	}

	// Get current version
	current, err := m.getCurrentVersion(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get current version: %w", err)
	}
	status.CurrentVersion = current

	// Load all migrations
	migrations, err := m.LoadMigrations()
	if err != nil {
		return nil, fmt.Errorf("failed to load migrations: %w", err)
	}

	// Get applied migrations with metadata
	type appliedInfo struct {
		Version    int
		Name       string
		AppliedAt  time.Time
		DurationMs int
	}

	appliedInfoMap := make(map[int]*appliedInfo)
	err = m.ensureSchemaTable(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to ensure schema table: %w", err)
	}

	rows, err := m.db.Query(ctx, `
		SELECT version, name, applied_at, duration_ms
		FROM schema_migrations
		ORDER BY version
	`)
	if err != nil {
		return nil, fmt.Errorf("failed to query applied migrations: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var info appliedInfo
		if err := rows.Scan(&info.Version, &info.Name, &info.AppliedAt, &info.DurationMs); err != nil {
			return nil, fmt.Errorf("failed to scan migration info: %w", err)
		}
		appliedInfoMap[info.Version] = &info
	}

	// Build status list
	for _, mig := range migrations {
		ms := &MigrationStatus{
			Version:     mig.Version,
			Name:        mig.Name,
			Description: mig.Description,
			Applied:     appliedInfoMap[mig.Version] != nil,
		}
		if info, ok := appliedInfoMap[mig.Version]; ok {
			ms.AppliedAt = &info.AppliedAt
			ms.DurationMs = info.DurationMs
		}
		status.Migrations = append(status.Migrations, ms)
	}

	return status, nil
}

// Version returns the current migration version. It only reads: unlike up,
// down and status it never creates the ledger tables, so it works as the
// runtime role (openidx_app), which has no CREATE on the schema. It used to go
// through ensureSchemaTable and failed with 42501 for that role, the one a
// deploy's preflight naturally has at hand. A database with no
// schema_migrations table has no migrations applied: version 0.
func (m *Migrator) Version(ctx context.Context) (int, error) {
	var exists bool
	if err := m.db.QueryRow(ctx, "SELECT to_regclass('schema_migrations') IS NOT NULL").Scan(&exists); err != nil {
		return 0, fmt.Errorf("failed to look for the schema_migrations table: %w", err)
	}
	if !exists {
		return 0, nil
	}
	var version int
	if err := m.db.QueryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&version); err != nil {
		return 0, fmt.Errorf("failed to get current version: %w", err)
	}
	return version, nil
}

// Status represents migration status
type Status struct {
	CurrentVersion int
	Migrations     []*MigrationStatus
}

// MigrationStatus represents the status of a single migration
type MigrationStatus struct {
	Version     int
	Name        string
	Description string
	Applied     bool
	AppliedAt   *time.Time
	DurationMs  int
}

// splitSQL splits SQL statements by semicolon at a line's end, for NoTransaction
// migrations: a text sent whole is one transaction. It does not follow a dollar
// quote that starts in the middle of a line, so those hold plain statements.
func (m *Migrator) splitSQL(sql string) []string {
	// Simple implementation - split by semicolon
	// A more sophisticated version would handle dollar quotes, etc.
	var statements []string
	var current strings.Builder
	inDollarQuote := false
	dollarTag := ""

	lines := strings.Split(sql, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Skip comments
		if strings.HasPrefix(trimmed, "--") {
			continue
		}

		// Check for dollar quote start/end
		if !inDollarQuote && strings.HasPrefix(trimmed, "$$") {
			inDollarQuote = true
			dollarTag = "$$"
		} else if inDollarQuote && strings.HasPrefix(trimmed, dollarTag) {
			inDollarQuote = false
			dollarTag = ""
		}

		current.WriteString(line)
		current.WriteString("\n")

		// Check for statement terminator
		if !inDollarQuote && strings.HasSuffix(trimmed, ";") {
			stmt := current.String()
			statements = append(statements, stmt)
			current.Reset()
		}
	}

	// Add any remaining content
	if current.Len() > 0 {
		statements = append(statements, current.String())
	}

	return statements
}
