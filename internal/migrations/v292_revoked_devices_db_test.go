package migrations_test

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/migrations"
)

// TestV292RevokedDevicesRestored: a device the sweep moved out of revoked or
// retired is set back; a reinstated, quarantined or merely lapsed one, one that
// enrolled again before any sweep, and one nothing proves was revoked, keeps its
// status.
func TestV292RevokedDevicesRestored(t *testing.T) {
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
	if err := m.MigrateTo(ctx, 291); err != nil {
		t.Fatalf("migrate to 291: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	agent := func(id, status, extra string) {
		exec(`INSERT INTO enrolled_agents (agent_id, device_id, auth_token_hash, status, org_id)
			VALUES ($1, $1, 'h', $2, $3)`, id, status, org)
		if extra != "" {
			exec(`UPDATE enrolled_agents SET `+extra+` WHERE agent_id = $1`, id)
		}
	}
	event := func(kind, id, detail, ago string) {
		exec(`INSERT INTO unified_audit_events (id, org_id, source, event_type, details, created_at)
			VALUES (gen_random_uuid(), $1, 'access-service', $2,
			        jsonb_build_object('agent_id', $3::text, 'detail', $4::text, 'outcome', 'success'),
			        NOW() - $5::interval)`,
			org, kind, id, detail, ago)
	}

	agent("revoked-flipped", "suspended", "")
	event("agent.revoked", "revoked-flipped", "admin action", "3 days")
	agent("self-revoked-flipped", "suspended", "")
	event("device.revoked", "self-revoked-flipped", "", "3 days")
	agent("revoked-reenrolled", "active", "")
	event("agent.revoked", "revoked-reenrolled", "admin action", "3 days")
	event("agent.suspended", "revoked-reenrolled", "grace period expired", "2 days")
	// Re-enrolled after the revoke, before any sweep: let back in, then lapsed.
	agent("reenrolled-then-lapsed", "suspended", "")
	event("agent.revoked", "reenrolled-then-lapsed", "admin action", "9 days")
	event("agent.enrolled", "reenrolled-then-lapsed", "method=token", "8 days")
	event("agent.suspended", "reenrolled-then-lapsed", "grace period expired", "2 days")
	// The same with no sweep event: suspended by the kill switch, or in use.
	agent("reenrolled-suspended", "suspended", "")
	event("agent.revoked", "reenrolled-suspended", "admin action", "9 days")
	event("agent.enrolled", "reenrolled-suspended", "method=token", "8 days")
	// The sweep first, then the enrolment: the flip this migration is for.
	agent("swept-then-enrolled", "active", "")
	event("agent.revoked", "swept-then-enrolled", "admin action", "9 days")
	event("agent.suspended", "swept-then-enrolled", "grace period expired", "8 days")
	event("agent.enrolled", "swept-then-enrolled", "method=token", "7 days")
	agent("retired-flipped", "suspended", "retired_at = NOW()")
	agent("reinstated", "suspended", "reinstated_at = NOW() - interval '1 day'")
	event("agent.revoked", "reinstated", "admin action", "3 days")
	agent("quarantined", "suspended", "quarantined_at = NOW()")
	event("agent.revoked", "quarantined", "admin action", "3 days")
	agent("lapsed", "suspended", "")
	event("agent.suspended", "lapsed", "grace period expired", "2 days")

	if err := m.MigrateTo(ctx, 292); err != nil {
		t.Fatalf("migrate to 292: %v", err)
	}
	for id, want := range map[string]string{
		"revoked-flipped": "revoked", "self-revoked-flipped": "revoked", "revoked-reenrolled": "revoked",
		"reenrolled-then-lapsed": "suspended", "reenrolled-suspended": "suspended", "swept-then-enrolled": "revoked",
		"retired-flipped": "retired", "reinstated": "suspended", "quarantined": "suspended", "lapsed": "suspended",
	} {
		var got string
		if err := db.Pool.QueryRow(ctx, `SELECT status FROM enrolled_agents WHERE agent_id = $1`, id).Scan(&got); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if got != want {
			t.Errorf("%s: status %q, want %q", id, got, want)
		}
	}
	if err := m.RollbackTo(ctx, 291); err != nil {
		t.Fatalf("back to 291: %v", err)
	}
}
