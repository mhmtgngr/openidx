package identity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// Offboarding is one operation, so a partial one is not reported as whole.
//
// Five statements make up a leaver: disable the account, revoke the API keys,
// remove the group memberships, remove the role assignments, terminate the
// sessions. Only the first had its error checked; the other four ran as bare
// Exec calls with the error discarded, and the handler then answered "User
// offboarded successfully". So a leaver could be disabled while keeping every
// API key, every group, every role and every live session -- and the operator
// who pressed the button was told the offboarding was complete, which is the
// reason nobody would go back and look.
func TestOffboardingIsAllOrNothing(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()

	ctx := context.Background()
	if _, err := db.Pool.Exec(ctx, `
		CREATE TABLE users (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), username VARCHAR(64),
			enabled BOOLEAN DEFAULT true, org_id UUID, updated_at TIMESTAMPTZ,
    user_type VARCHAR(16) NOT NULL DEFAULT 'internal', account_status VARCHAR(16) NOT NULL DEFAULT 'active', vendor_org_id UUID, sponsor_user_id UUID, account_expires_at TIMESTAMPTZ, status_changed_at TIMESTAMPTZ, access_severed_at TIMESTAMPTZ
);
		CREATE TABLE api_keys (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID, status VARCHAR(16), org_id UUID);
		CREATE TABLE group_memberships (user_id UUID, group_id UUID, org_id UUID, expires_at TIMESTAMPTZ);
		CREATE TABLE user_roles (user_id UUID, role_id UUID, org_id UUID, expires_at TIMESTAMPTZ);
		CREATE TABLE sessions (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), user_id UUID, org_id UUID,
			client_id VARCHAR(255) NOT NULL DEFAULT 'rp-a', revoked BOOLEAN DEFAULT false);
		CREATE TABLE oauth_refresh_tokens (token VARCHAR(500) PRIMARY KEY, client_id VARCHAR(255),
			user_id UUID, session_id UUID, org_id UUID, revoked_at TIMESTAMPTZ);
		-- what the last-administrator check (internal/jitgrant) reads
		CREATE TABLE IF NOT EXISTS users (id uuid PRIMARY KEY DEFAULT gen_random_uuid(), org_id uuid);
		ALTER TABLE users ADD COLUMN IF NOT EXISTS enabled boolean DEFAULT true,
			ADD COLUMN IF NOT EXISTS user_type varchar(16) DEFAULT 'internal',
			ADD COLUMN IF NOT EXISTS created_at timestamptz DEFAULT now();
		CREATE TABLE IF NOT EXISTS roles (id uuid PRIMARY KEY, org_id uuid, name varchar(255));
		CREATE TABLE IF NOT EXISTS user_roles (user_id uuid, role_id uuid, org_id uuid, expires_at timestamptz);
	`); err != nil {
		t.Fatalf("schema: %v", err)
	}
	// The sixth write is the account-disabled signal to the SSF receivers
	// (migration v196, applied from the DDL the loader ships): it rides the
	// same transaction, so it is subject to the same all-or-nothing claim.
	// The seventh is the capture of the leaver's sessions for back-channel
	// logout (v198): it rides the transaction too, and it runs FIRST, because
	// the row it reads is what the "terminate the sessions" step deletes.
	for _, v := range []int{196, 198} {
		if _, err := db.Pool.Exec(ctx, registeredMigrationUpSQL(t, v)); err != nil {
			t.Fatalf("schema (v%d): %v", v, err)
		}
	}

	const org = "00000000-0000-0000-0000-0000000000e1"
	var userID string
	if err := db.Pool.QueryRow(ctx,
		`INSERT INTO users (username, org_id) VALUES ('leaver', $1) RETURNING id::text`, org).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	seed := func(q string) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, userID, org); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	seed(`INSERT INTO api_keys (user_id, status, org_id) VALUES ($1, 'active', $2)`)
	seed(`INSERT INTO group_memberships (user_id, group_id, org_id) VALUES ($1, gen_random_uuid(), $2)`)
	seed(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, gen_random_uuid(), $2)`)
	seed(`INSERT INTO sessions (user_id, org_id) VALUES ($1, $2)`)
	// Bound to no session, as the device authorization grant issues them.
	seed(`INSERT INTO oauth_refresh_tokens (token, client_id, user_id, org_id) VALUES ('rt', 'rp-a', $1, $2)`)

	gin.SetMode(gin.TestMode)
	svc := &Service{db: db, logger: zap.NewNop()}
	offboard := func() int {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Params = gin.Params{{Key: "id", Value: userID}}
		c.Request = httptest.NewRequest(http.MethodPost, "/users/"+userID+"/offboard", nil).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: org}))
		svc.handleOffboardUser(c)
		return w.Code
	}
	count := func(q string) int {
		t.Helper()
		var n int
		if err := db.Pool.QueryRow(ctx, q, userID).Scan(&n); err != nil {
			t.Fatalf("count (%s): %v", q, err)
		}
		return n
	}
	pendingSignals := func() int {
		t.Helper()
		return count(`SELECT COUNT(*) FROM ssf_pending_events WHERE subject_id=$1
			AND event_type='https://schemas.openid.net/secevent/risc/event-type/account-disabled'`)
	}
	pendingLogouts := func() int {
		t.Helper()
		return count(`SELECT COUNT(*) FROM backchannel_logout_pending WHERE user_id=$1`)
	}
	stillHeld := func() (int, int, int, int, bool) {
		t.Helper()
		var enabled bool
		if err := db.Pool.QueryRow(ctx, `SELECT enabled FROM users WHERE id=$1`, userID).Scan(&enabled); err != nil {
			t.Fatalf("read the account: %v", err)
		}
		return count(`SELECT COUNT(*) FROM api_keys WHERE user_id=$1 AND status='active'`),
			count(`SELECT COUNT(*) FROM group_memberships WHERE user_id=$1`),
			count(`SELECT COUNT(*) FROM user_roles WHERE user_id=$1`),
			count(`SELECT COUNT(*) FROM sessions WHERE user_id=$1`),
			enabled
	}

	t.Run("a step that cannot run changes nothing", func(t *testing.T) {
		// user_roles out of reach: the account disable, the key revocation and
		// the group removal all succeed before it. That is exactly the state
		// the discarded errors produced and reported as success.
		if _, err := db.Pool.Exec(ctx, `ALTER TABLE user_roles RENAME TO user_roles_hidden`); err != nil {
			t.Fatalf("hide user_roles: %v", err)
		}
		code := offboard()
		if _, err := db.Pool.Exec(ctx, `ALTER TABLE user_roles_hidden RENAME TO user_roles`); err != nil {
			t.Fatalf("restore user_roles: %v", err)
		}

		if code != http.StatusInternalServerError {
			t.Errorf("a partial offboarding answered %d, want 500", code)
		}
		keys, groups, roles, sessions, enabled := stillHeld()
		if !enabled || keys != 1 || groups != 1 || roles != 1 || sessions != 1 {
			t.Errorf("a failed offboarding left the account half-processed: enabled=%v keys=%d "+
				"groups=%d roles=%d sessions=%d; all five steps are one operation",
				enabled, keys, groups, roles, sessions)
		}
		if n := pendingSignals(); n != 0 {
			t.Errorf("a failed offboarding told the SSF receivers the account was disabled (%d pending signal(s)); it was not", n)
		}
		if n := pendingLogouts(); n != 0 {
			t.Errorf("a failed offboarding told the relying parties the sessions ended (%d pending logout(s)); they did not", n)
		}
	})

	t.Run("a signal that cannot be written changes nothing", func(t *testing.T) {
		// The five sever steps all succeed; only the signal to the receivers
		// cannot be written. If the enqueue rode outside the transaction the
		// leaver would be disabled, the operator told "offboarded", and the
		// partners never told at all -- the exact shape this item removes.
		if _, err := db.Pool.Exec(ctx, `ALTER TABLE ssf_pending_events RENAME TO ssf_pending_events_hidden`); err != nil {
			t.Fatalf("hide ssf_pending_events: %v", err)
		}
		code := offboard()
		if _, err := db.Pool.Exec(ctx, `ALTER TABLE ssf_pending_events_hidden RENAME TO ssf_pending_events`); err != nil {
			t.Fatalf("restore ssf_pending_events: %v", err)
		}
		if code != http.StatusInternalServerError {
			t.Errorf("an offboarding whose signal was not written answered %d, want 500", code)
		}
		keys, groups, roles, sessions, enabled := stillHeld()
		if !enabled || keys != 1 || groups != 1 || roles != 1 || sessions != 1 {
			t.Errorf("the sever committed without its signal: enabled=%v keys=%d groups=%d roles=%d sessions=%d",
				enabled, keys, groups, roles, sessions)
		}
	})

	t.Run("a complete offboarding removes everything", func(t *testing.T) {
		if n := count(`SELECT COUNT(*) FROM oauth_refresh_tokens WHERE user_id=$1 AND revoked_at IS NULL`); n != 1 {
			t.Errorf("the offboardings that failed revoked the refresh token (%d live, want 1)", n)
		}
		if code := offboard(); code != http.StatusOK {
			t.Fatalf("offboard answered %d, want 200", code)
		}
		if n := count(`SELECT COUNT(*) FROM oauth_refresh_tokens WHERE user_id=$1 AND revoked_at IS NULL`); n != 0 {
			t.Errorf("the leaver holds %d live refresh token(s)", n)
		}
		keys, groups, roles, sessions, enabled := stillHeld()
		if enabled || keys != 0 || groups != 0 || roles != 0 || sessions != 0 {
			t.Errorf("a leaver kept something: enabled=%v keys=%d groups=%d roles=%d sessions=%d",
				enabled, keys, groups, roles, sessions)
		}
		if n := pendingSignals(); n != 1 {
			t.Errorf("a completed offboarding left %d account-disabled signal(s) for the SSF receivers, want exactly 1", n)
		}
	})
}

// registeredMigrationUpSQL applies what the loader actually ships, not a copy
// of it: a v196 that stops being registered, or whose DDL drifts from what the
// producer writes, fails here rather than passing against a duplicate.
func registeredMigrationUpSQL(t *testing.T, version int) string {
	t.Helper()
	for _, m := range migrations.All() {
		if m.Version == version {
			return m.UpSQL
		}
	}
	t.Fatalf("migration v%d is not registered", version)
	return ""
}
