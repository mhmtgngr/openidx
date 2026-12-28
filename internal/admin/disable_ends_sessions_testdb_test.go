package admin

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A disabled account's sessions were left alive: refused while it was disabled,
// and working again the day somebody enabled it.
func TestABulkDisableEndsTheSessions(t *testing.T) {
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: org})
	s := &Service{db: db, logger: zap.NewNop()}
	seed := func(name string) (user, session string) {
		t.Helper()
		name = fmt.Sprintf("%s-%d", name, time.Now().UnixNano())
		if err := db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, enabled)
			VALUES ($1::uuid, $2::text, $2::text || '@example.test', true) RETURNING id::text`, org, name).Scan(&user); err != nil {
			t.Fatal(err)
		}
		if err := db.Pool.QueryRow(ctx, `INSERT INTO sessions (id, user_id, client_id, org_id, started_at, last_seen_at, expires_at)
			VALUES ($1, $2, 'admin-console', $3::uuid, NOW(), NOW(), NOW() + interval '1 hour') RETURNING id::text`,
			uuid.NewString(), user, org).Scan(&session); err != nil {
			t.Fatal(err)
		}
		return user, session
	}
	alive := func(session string) (on bool) {
		if err := db.Pool.QueryRow(ctx, `SELECT NOT COALESCE(revoked, false) FROM sessions WHERE id = $1`, session).Scan(&on); err != nil {
			t.Fatal(err)
		}
		return on
	}
	leaver, theirs := seed("leaver")
	_, other := seed("stays")
	op := uuid.NewString()
	if _, err := db.Pool.Exec(ctx, `INSERT INTO bulk_operations (id, org_id, type, status) VALUES ($1, $2::uuid, 'disable_users', 'processing')`, op, org); err != nil {
		t.Fatal(err)
	}
	s.executeBulkOperation(org, op, "disable_users", []string{leaver}, nil)
	if alive(theirs) {
		t.Error("the disabled user's session is still alive")
	}
	if !alive(other) {
		t.Error("another user's session was ended")
	}
}
