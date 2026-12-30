package identity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// A person's request for trust reaches the queue administrators decide, tells
// them, and tells the person the decision. A device that is not theirs, is
// already trusted or had its access ended is refused.
func TestOwnDeviceTrustRequest(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.Skip("no test database")
	}
	t.Cleanup(cleanup)
	ctx := context.Background()
	require.NoError(t, migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1))
	svc := &Service{db: db, logger: zap.NewNop()}

	var org string
	require.NoError(t, db.Pool.QueryRow(ctx,
		`INSERT INTO organizations (name, slug) VALUES ('own-trust', 'own-trust') RETURNING id::text`).Scan(&org))
	ctx = orgctx.With(ctx, orgctx.Org{ID: org})
	user := func(name string) (id string) {
		require.NoError(t, db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, enabled)
			VALUES ($1, $2::text, $2::text || '@example.test', true) RETURNING id::text`, org, name).Scan(&id))
		return id
	}
	admin, me, other := user("trust-admin"), user("trust-me"), user("trust-other")
	_, err := db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, org_id)
		SELECT $1, id, org_id FROM roles WHERE name = 'admin' AND org_id = $2`, admin, org)
	require.NoError(t, err)
	var roles int
	require.NoError(t, db.Pool.QueryRow(ctx, `SELECT count(*) FROM user_roles WHERE user_id = $1`, admin).Scan(&roles))
	if roles == 0 {
		var role string
		require.NoError(t, db.Pool.QueryRow(ctx,
			`INSERT INTO roles (name, org_id) VALUES ('admin', $1) RETURNING id::text`, org).Scan(&role))
		_, err = db.Pool.Exec(ctx, `INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, admin, role, org)
		require.NoError(t, err)
	}
	device := func(owner, fp string, trusted bool) (id string) {
		require.NoError(t, db.Pool.QueryRow(ctx, `INSERT INTO known_devices (id, user_id, fingerprint, name, trusted, org_id)
			VALUES (gen_random_uuid(), $1, $2, $2, $3, $4) RETURNING id::text`, owner, fp, trusted, org).Scan(&id))
		return id
	}
	mine := device(me, "fp-mine", false)
	revoked := device(me, "fp-revoked", false)
	_, err = db.Pool.Exec(ctx, `INSERT INTO enrolled_agents (agent_id, device_id, status, auth_token_hash, enrolled_at, org_id, known_device_id)
		VALUES ('agent-revoked', 'device-revoked', 'revoked', 'x', NOW(), $1, $2)`, org, revoked)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		device string
		want   error
	}{
		"another person's": {device(other, "fp-other", false), ErrTrustDeviceNotFound},
		"not an id":        {"device-1", ErrTrustDeviceNotFound},
		"already trusted":  {device(me, "fp-trusted", true), ErrDeviceAlreadyTrusted},
		"access ended":     {revoked, ErrDeviceAccessEnded},
	} {
		_, err := svc.RequestOwnDeviceTrust(ctx, me, tc.device, "please")
		assert.ErrorIs(t, err, tc.want, name)
	}

	req, err := svc.RequestOwnDeviceTrust(ctx, me, mine, "my laptop")
	require.NoError(t, err)
	assert.Equal(t, "pending", req.Status)
	_, err = svc.RequestOwnDeviceTrust(ctx, me, mine, "again")
	assert.ErrorIs(t, err, ErrTrustRequestPending)

	queue, _, err := svc.ListDeviceTrustRequests(ctx, "pending", "", 0, 0)
	require.NoError(t, err)
	require.Len(t, queue, 1)
	assert.Equal(t, "my laptop", queue[0].Justification)
	notified := func(userID, link string) (n int) {
		require.NoError(t, db.Pool.QueryRow(ctx,
			`SELECT count(*) FROM notifications WHERE user_id = $1 AND link = $2`, userID, link).Scan(&n))
		return n
	}
	assert.Equal(t, 1, notified(admin, "/device-trust-approval"), "the administrator is told")

	require.NoError(t, svc.ApproveDeviceTrustRequest(ctx, req.ID, admin, "ok"))
	var trusted bool
	require.NoError(t, db.Pool.QueryRow(ctx, `SELECT trusted FROM known_devices WHERE id = $1`, mine).Scan(&trusted))
	assert.True(t, trusted)
	assert.Positive(t, notified(me, "/my-devices"), "the person is told the decision")
}

// What must not end in trust: an overdue request, a device whose agent was
// revoked after the request was filed (also when its link is gone), and a
// request its own author would settle by naming the device.
func TestTrustRequestIsNotApprovedPastItsExpiryOrARevoke(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.Skip("no test database")
	}
	t.Cleanup(cleanup)
	ctx := context.Background()
	require.NoError(t, migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1))
	svc := &Service{db: db, logger: zap.NewNop()}
	var org, me string
	require.NoError(t, db.Pool.QueryRow(ctx,
		`INSERT INTO organizations (name, slug) VALUES ('late-trust', 'late-trust') RETURNING id::text`).Scan(&org))
	ctx = orgctx.With(ctx, orgctx.Org{ID: org})
	require.NoError(t, db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1, 'late-me', 'late-me@example.test', true) RETURNING id::text`, org).Scan(&me))
	device := func(fp, name string) (id string) {
		require.NoError(t, db.Pool.QueryRow(ctx, `INSERT INTO known_devices (id, user_id, fingerprint, name, trusted, org_id)
			VALUES (gen_random_uuid(), $1, $2, $3, false, $4) RETURNING id::text`, me, fp, name, org).Scan(&id))
		return id
	}
	trusted := func(id string) (yes bool) {
		require.NoError(t, db.Pool.QueryRow(ctx, `SELECT trusted FROM known_devices WHERE id = $1`, id).Scan(&yes))
		return yes
	}

	// An overdue request is over for a rejection as much as for an approval,
	// and one still open can be rejected.
	stale, err := svc.RequestOwnDeviceTrust(ctx, me, device("fp-stale", "stale"), "")
	require.NoError(t, err)
	_, err = db.Pool.Exec(ctx, `UPDATE device_trust_requests SET auto_expire_at = NOW() - INTERVAL '1 minute' WHERE id = $1`, stale.ID)
	require.NoError(t, err)
	assert.Error(t, svc.RejectDeviceTrustRequest(ctx, stale.ID, me, ""), "rejecting an overdue request")
	var status string
	require.NoError(t, db.Pool.QueryRow(ctx, `SELECT status FROM device_trust_requests WHERE id = $1`, stale.ID).Scan(&status))
	assert.Equal(t, "expired", status)
	open, err := svc.RequestOwnDeviceTrust(ctx, me, device("fp-open", "open"), "")
	require.NoError(t, err)
	assert.NoError(t, svc.RejectDeviceTrustRequest(ctx, open.ID, me, ""))

	late := device("fp-late", "late")
	req, err := svc.RequestOwnDeviceTrust(ctx, me, late, "")
	require.NoError(t, err)
	_, err = db.Pool.Exec(ctx, `UPDATE device_trust_requests SET auto_expire_at = NOW() - INTERVAL '1 minute' WHERE id = $1`, req.ID)
	require.NoError(t, err)
	assert.Error(t, svc.ApproveDeviceTrustRequest(ctx, req.ID, me, ""), "an overdue request")
	assert.False(t, trusted(late))
	count, err := svc.GetPendingRequestCount(ctx)
	require.NoError(t, err)
	assert.Zero(t, count)
	_, err = svc.RequestOwnDeviceTrust(ctx, me, late, "")
	assert.NoError(t, err, "an overdue request does not stand in the way of a new one")

	for _, linked := range []bool{true, false} {
		fp := "agent:device-unlinked"
		if linked {
			fp = "agent:device-linked"
		}
		id := device(fp, fp)
		req, err := svc.RequestOwnDeviceTrust(ctx, me, id, "")
		require.NoError(t, err)
		_, err = db.Pool.Exec(ctx, `INSERT INTO enrolled_agents (agent_id, device_id, status, auth_token_hash, enrolled_at, org_id, known_device_id)
			VALUES ('a-' || $1::text, substr($1::text, 7), 'revoked', 'x-' || $1::text, NOW(), $2, CASE WHEN $4 THEN $3::uuid END)`, fp, org, id, linked)
		require.NoError(t, err)
		assert.ErrorIs(t, svc.ApproveDeviceTrustRequest(ctx, req.ID, me, ""), ErrDeviceAccessEnded, fp)
		assert.Error(t, svc.trustDevice(ctx, me, fp), "a revoke landing during the approval")
		assert.False(t, trusted(id), fp)
	}

	require.NoError(t, svc.UpdateDeviceTrustSettings(ctx, &DeviceTrustSettings{AutoApproveCorporateDevs: true}))
	named := device("fp-named", "Corporate Laptop")
	req, err = svc.RequestOwnDeviceTrust(ctx, me, named, "")
	require.NoError(t, err)
	assert.Equal(t, "pending", req.Status, "a name its owner chose approves nothing")
	assert.False(t, trusted(named))
}

// A decision that arrives while another one is being written loses: it is
// answered 409 and changes nothing, so a trusted device's request never reads
// "rejected". A request still pending is decided.
func TestADeviceTrustRejectionDoesNotOverwriteAnApproval(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.Skip("no test database")
	}
	t.Cleanup(cleanup)
	require.NoError(t, migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(context.Background(), -1))
	svc := &Service{db: db, logger: zap.NewNop()}
	var org, me string
	require.NoError(t, db.Pool.QueryRow(context.Background(),
		`INSERT INTO organizations (name, slug) VALUES ('race-trust', 'race-trust') RETURNING id::text`).Scan(&org))
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: org})
	require.NoError(t, db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1, 'race-me', 'race-me@example.test', true) RETURNING id::text`, org).Scan(&me))
	file := func(fp string) string {
		var device string
		require.NoError(t, db.Pool.QueryRow(ctx, `INSERT INTO known_devices (id, user_id, fingerprint, name, trusted, org_id)
			VALUES (gen_random_uuid(), $1, $2, $2, false, $3) RETURNING id::text`, me, fp, org).Scan(&device))
		req, err := svc.RequestOwnDeviceTrust(ctx, me, device, "")
		require.NoError(t, err)
		return req.ID
	}
	status := func(id string) (st string) {
		require.NoError(t, db.Pool.QueryRow(ctx, `SELECT status FROM device_trust_requests WHERE id = $1`, id).Scan(&st))
		return st
	}
	reject := func(id string) int {
		r := gin.New()
		r.POST("/r/:request_id", func(c *gin.Context) {
			c.Request = c.Request.WithContext(ctx)
			c.Set("user_id", me)
			svc.handleRejectDeviceTrust(c)
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/r/"+id, strings.NewReader(`{}`)))
		return w.Code
	}

	open := file("fp-race-open")
	assert.Equal(t, http.StatusOK, reject(open))
	assert.Equal(t, "rejected", status(open))
	assert.Equal(t, http.StatusConflict, reject(open), "rejecting it again")

	raced := file("fp-race")
	tx, err := db.Pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(context.Background()) }()
	_, err = tx.Exec(ctx, `UPDATE device_trust_requests SET status = 'approved' WHERE id = $1 AND org_id = $2`, raced, org)
	require.NoError(t, err)
	done := make(chan int, 1)
	go func() { done <- reject(raced) }()
	select {
	case code := <-done:
		t.Fatalf("the rejection did not wait for the approval: %d", code)
	case <-time.After(500 * time.Millisecond):
	}
	require.NoError(t, tx.Commit(ctx))
	assert.Equal(t, http.StatusConflict, <-done)
	assert.Equal(t, "approved", status(raced))
}
