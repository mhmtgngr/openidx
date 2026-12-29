package migrations_test

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/migrations"
)

// TestV282KeepsEventsWhenTheirUserGoes: before 282 deleting a user nulls the
// actor of its events, after it the event is untouched, and the rollback puts
// the keys back over events whose user is gone.
func TestV282KeepsEventsWhenTheirUserGoes(t *testing.T) {
	db, _, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	const org = "00000000-0000-0000-0000-000000000010"
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	count := func(q string, args ...interface{}) (n int) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, q, args...).Scan(&n); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return n
	}
	// orphan records an event by a new user, deletes the user and reports how
	// many events still name it.
	orphan := func(user, name string) int {
		t.Helper()
		exec(`INSERT INTO users (id, username, email, org_id) VALUES ($1, $2::text, $2::text || '@test.local', $3)`, user, name, org)
		exec(`INSERT INTO unified_audit_events (org_id, source, event_type, user_id) VALUES ($1, 'openidx', $2, $3)`, org, name, user)
		exec(`DELETE FROM users WHERE id = $1`, user)
		return count(`SELECT COUNT(*) FROM unified_audit_events WHERE event_type = $1 AND user_id = $2`, name, user)
	}

	exec("DROP SCHEMA public CASCADE")
	exec("CREATE SCHEMA public")
	m := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop())
	if err := m.MigrateTo(ctx, 280); err != nil {
		t.Fatalf("migrate to 280: %v", err)
	}
	if n := orphan("77777777-0000-0000-0000-0000000000e1", "v282-before"); n != 0 {
		t.Fatalf("before 282 the event kept its deleted actor; this test compares nothing")
	}
	if err := m.MigrateTo(ctx, 282); err != nil {
		t.Fatalf("migrate to 282: %v", err)
	}
	if n := orphan("77777777-0000-0000-0000-0000000000e2", "v282-after"); n != 1 {
		t.Errorf("deleting the user still rewrote its event")
	}
	if n := count(`SELECT COUNT(*) FROM unified_audit_events WHERE event_hash IS NULL AND siem_forwarded_at IS NULL`); n != 2 {
		t.Errorf("%d events wait to be sealed and forwarded, want both", n)
	}

	if err := m.RollbackTo(ctx, 280); err != nil {
		t.Fatalf("roll back to 280: %v", err)
	}
	if n := count(`SELECT COUNT(*) FROM unified_audit_events`); n != 2 {
		t.Errorf("%d events after the rollback, want 2", n)
	}
	if n := orphan("77777777-0000-0000-0000-0000000000e3", "v282-back"); n != 0 {
		t.Errorf("the rollback did not restore the key to users")
	}
}

// TestV282CountsWhatTheCursorPassedAsSent: an upgrade does not send the history
// again, does not lose what was still waiting, and leaves an install that never
// forwarded anything with everything unsent. The rollback keeps the cursor.
func TestV282CountsWhatTheCursorPassedAsSent(t *testing.T) {
	for name, forwarded := range map[string]bool{"forwarding": true, "never forwarded": false} {
		t.Run(name, func(t *testing.T) {
			db, _, cleanup := adminPoolOrSkip(t)
			defer cleanup()
			ctx := context.Background()
			exec := func(q string, args ...interface{}) {
				t.Helper()
				if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
					t.Fatalf("(%s): %v", q, err)
				}
			}
			unsent := func() (n int) {
				t.Helper()
				if err := db.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM audit_events WHERE siem_forwarded_at IS NULL`).Scan(&n); err != nil {
					t.Fatal(err)
				}
				return n
			}
			exec("DROP SCHEMA public CASCADE")
			exec("CREATE SCHEMA public")
			m := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop())
			if err := m.MigrateTo(ctx, 280); err != nil {
				t.Fatalf("migrate to 280: %v", err)
			}
			exec(`DELETE FROM audit_events`)
			// Three events share the cursor's instant; the id decides between them.
			for i := 1; i <= 5; i++ {
				second := i
				if i == 2 || i == 4 {
					second = 3
				}
				exec(`INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome, org_id)
				      VALUES (('00000000-0000-0000-0000-00000000000' || $1::int)::uuid, '2026-01-01T00:00:00Z'::timestamptz + $2::int * INTERVAL '1 second',
				              'authentication', 'security', 'a', 'success', '00000000-0000-0000-0000-000000000010')`, i, second)
			}
			want := 5
			if forwarded {
				want = 2
				exec(`UPDATE siem_forward_cursor SET last_ts = '2026-01-01T00:00:03Z', last_id = '00000000-0000-0000-0000-000000000003'`)
			}
			if err := m.MigrateTo(ctx, 282); err != nil {
				t.Fatalf("migrate to 282: %v", err)
			}
			if n := unsent(); n != want {
				t.Errorf("%d events wait to be forwarded after the upgrade, want %d", n, want)
			}
			// The mark must not come from a default on rows written later.
			exec(`INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome, org_id)
			      VALUES (gen_random_uuid(), NOW(), 'authentication', 'security', 'a', 'success', '00000000-0000-0000-0000-000000000010')`)
			if n := unsent(); n != want+1 {
				t.Errorf("a new event arrived already marked as sent")
			}
			if err := m.RollbackTo(ctx, 280); err != nil {
				t.Fatalf("roll back to 280: %v", err)
			}
			if err := m.MigrateTo(ctx, 282); err != nil {
				t.Fatalf("migrate to 282 again: %v", err)
			}
		})
	}
}

// TestV282KeepsUnsentEventsUnderRowSecurity: audit_events forces row security on
// its owner too, so a migration run by an owner without BYPASSRLS must still
// find the events that wait to be sent, not count them as sent.
func TestV282KeepsUnsentEventsUnderRowSecurity(t *testing.T) {
	db, adminURL, cleanup := adminPoolOrSkip(t)
	defer cleanup()
	ctx := context.Background()
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	const owner = "openidx_v282_owner"
	exec("DROP SCHEMA public CASCADE")
	exec("CREATE SCHEMA public")
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, 280); err != nil {
		t.Fatalf("migrate to 280: %v", err)
	}
	exec(`DELETE FROM audit_events`)
	for i := 1; i <= 3; i++ {
		exec(`INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome, org_id)
		      VALUES (('00000000-0000-0000-0000-00000000000' || $1::int)::uuid, '2026-01-01T00:00:00Z'::timestamptz + $1::int * INTERVAL '1 second',
		              'authentication', 'security', 'a', 'success', '00000000-0000-0000-0000-000000000010')`, i)
	}
	exec(`UPDATE siem_forward_cursor SET last_ts = '2026-01-01T00:00:01Z', last_id = '00000000-0000-0000-0000-000000000001'`)
	// The policy as migration 231 leaves it, and an owner it applies to.
	exec(`ALTER POLICY pol_audit_events_org_scope ON audit_events
	      USING (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)
	      WITH CHECK (org_id = NULLIF(current_setting('app.org_id', true), '')::uuid)`)
	exec(`DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '` + owner + `') THEN
	        CREATE ROLE ` + owner + ` LOGIN PASSWORD 'v282-not-a-credential' NOSUPERUSER NOBYPASSRLS; END IF; END $$`)
	exec(`DO $$ DECLARE r record; BEGIN
	        FOR r IN SELECT c.oid::regclass AS name FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
	                  WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') LOOP
	          EXECUTE format('ALTER TABLE %s OWNER TO ` + owner + `', r.name);
	        END LOOP; END $$`)
	exec("ALTER SCHEMA public OWNER TO " + owner)
	defer func() {
		_, _ = db.Pool.Exec(ctx, "REASSIGN OWNED BY "+owner+" TO CURRENT_USER")
		_, _ = db.Pool.Exec(ctx, "DROP OWNED BY "+owner)
		_, _ = db.Pool.Exec(ctx, "DROP ROLE IF EXISTS "+owner)
	}()

	u, err := parseURL(adminURL)
	if err != nil {
		t.Fatal(err)
	}
	asOwner, err := database.NewPostgres(swapUserAndDB(t, adminURL, owner, "v282-not-a-credential", strings.TrimPrefix(u.Path, "/")))
	if err != nil {
		t.Fatal(err)
	}
	defer asOwner.Close()
	if err := migrations.NewMigrator(asOwner.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, 282); err != nil {
		t.Fatalf("migrate to 282 as the owner: %v", err)
	}
	var unsent int
	var forced bool
	var policies int
	if err := db.Pool.QueryRow(ctx, `SELECT (SELECT COUNT(*) FROM audit_events WHERE siem_forwarded_at IS NULL),
		(SELECT relforcerowsecurity FROM pg_class WHERE oid = 'audit_events'::regclass),
		(SELECT COUNT(*) FROM pg_policies WHERE schemaname = 'public' AND tablename = 'audit_events')`).Scan(&unsent, &forced, &policies); err != nil {
		t.Fatal(err)
	}
	if unsent != 2 {
		t.Errorf("%d events wait to be forwarded after the upgrade, want 2", unsent)
	}
	if !forced || policies != 1 {
		t.Errorf("the migration changed the row security of audit_events: forced %t, %d policies", forced, policies)
	}
}
