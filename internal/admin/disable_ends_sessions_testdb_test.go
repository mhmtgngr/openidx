package admin

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/revocation"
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

// One request signs the whole organization out, and nobody else.
func TestEndingEverySessionOfAnOrganization(t *testing.T) {
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	const org = "00000000-0000-0000-0000-000000000010"
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	s := &Service{db: db, redis: &database.RedisClient{Client: client}, logger: zap.NewNop()}
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: org})
	stamp := time.Now().UnixNano()
	var otherOrg string
	if err := db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), `INSERT INTO organizations (name, slug) VALUES ($1::text, $1::text) RETURNING id::text`,
		fmt.Sprintf("other-%d", stamp)).Scan(&otherOrg); err != nil {
		t.Fatal(err)
	}
	seed := func(org, name string) (user, session string) {
		t.Helper()
		in := orgctx.With(context.Background(), orgctx.Org{ID: org})
		name = fmt.Sprintf("%s-%d", name, stamp)
		if err := db.Pool.QueryRow(in, `INSERT INTO users (org_id, username, email, enabled)
			VALUES ($1::uuid, $2::text, $2::text || '@example.test', true) RETURNING id::text`, org, name).Scan(&user); err != nil {
			t.Fatal(err)
		}
		session = uuid.NewString()
		if _, err := db.Pool.Exec(in, `INSERT INTO sessions (id, user_id, client_id, org_id, started_at, last_seen_at, expires_at)
			VALUES ($1, $2, 'admin-console', $3::uuid, NOW(), NOW(), NOW() + interval '1 hour')`, session, user, org); err != nil {
			t.Fatal(err)
		}
		return user, session
	}
	alive := func(org, session string) (on bool) {
		in := orgctx.With(context.Background(), orgctx.Org{ID: org})
		if err := db.Pool.QueryRow(in, `SELECT NOT COALESCE(revoked, false) FROM sessions WHERE id = $1`, session).Scan(&on); err != nil {
			t.Fatal(err)
		}
		return on
	}
	admin, adminSession := seed(org, "admin")
	user, userSession := seed(org, "user")
	_, elsewhere := seed(otherOrg, "elsewhere")
	call := func(body string, roles ...string) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodDelete, "/api/v1/sessions", strings.NewReader(body)).WithContext(ctx)
		c.Request.Header.Set("Content-Type", "application/json")
		c.Set("user_id", admin)
		c.Set("roles", roles)
		s.handleAdminRevokeAllSessions(c)
		c.Writer.WriteHeaderNow()
		return w.Code
	}
	if code := call(`{"confirm":true}`, "user"); code != http.StatusForbidden {
		t.Errorf("not an administrator: %d", code)
	}
	if code := call(`{"reason":"x"}`, "admin"); code != http.StatusBadRequest || !alive(org, userSession) {
		t.Errorf("without confirm: %d", code)
	}
	if code := call(`{"reason":"incident","confirm":true}`, "admin"); code != http.StatusAccepted {
		t.Fatalf("confirmed: %d", code)
	}
	for deadline := time.Now().Add(20 * time.Second); alive(org, adminSession) && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(org, userSession) || alive(org, adminSession) {
		t.Error("a session of the organization is alive")
	}
	if !alive(otherOrg, elsewhere) {
		t.Error("another organization's session was ended")
	}
	if !mini.Exists(revocation.UserTokensRevokedAtKey(user)) {
		t.Error("the user's access tokens were not cut")
	}
}
