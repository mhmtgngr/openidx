package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/jitgrant"
)

// adminGrant seeds a user of org A holding the admin role, and returns the
// user's id, the role's id and an item of campaign A that reviews the grant.
func (f *attFixture) adminGrant(name string) (user, role, item string) {
	f.t.Helper()
	scan := func(dst *string, q string, args ...any) {
		f.t.Helper()
		if err := f.db.Pool.QueryRow(f.ctx, q, args...).Scan(dst); err != nil {
			f.t.Fatalf("seed (%s): %v", q, err)
		}
	}
	scan(&role, `INSERT INTO roles (org_id, name) VALUES ($1, 'admin')
		ON CONFLICT (org_id, name) DO UPDATE SET name = excluded.name RETURNING id::text`, f.orgA)
	user = f.seedUser(name, f.orgA, true)
	f.holds(user, role)
	scan(&item, `INSERT INTO attestation_items (campaign_id, org_id, user_id, resource_type, resource_id, resource_name)
		VALUES ($1, $2, $3, 'role', $4, 'admin') RETURNING id::text`, f.campaignA, f.orgA, user, role)
	return user, role, item
}

func (f *attFixture) holds(user, role string) {
	f.t.Helper()
	if _, err := f.db.Pool.Exec(f.ctx,
		`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, user, role, f.orgA); err != nil {
		f.t.Fatalf("seed user_role: %v", err)
	}
}

func (f *attFixture) count(q string, args ...any) (n int) {
	f.t.Helper()
	if err := f.db.Pool.QueryRow(f.ctx, q, args...).Scan(&n); err != nil {
		f.t.Fatalf("count (%s): %v", q, err)
	}
	return n
}

func (f *attFixture) decide(item, decision string) int {
	f.t.Helper()
	return f.call(f.orgA, http.MethodPost, "/", gin.Params{{Key: "id", Value: f.campaignA}, {Key: "itemId", Value: item}},
		map[string]string{"decision": decision, "comments": "no longer needed"}, f.svc.handleDecideAttestationItem).Code
}

// A reviewer's revocation never takes away the organization's last
// administrator role: the answer is 409 and the item stays undecided.
func TestAttestationRevocationKeepsTheLastAdministrator(t *testing.T) {
	f, cleanup := newAttFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	first, role, firstItem := f.adminGrant("att-first-admin")
	second, _, secondItem := f.adminGrant("att-second-admin")
	held := func(user string) int {
		return f.count(`SELECT count(*) FROM user_roles WHERE user_id = $1 AND role_id = $2`, user, role)
	}

	if code := f.decide(firstItem, "revoked"); code != http.StatusOK || held(first) != 0 {
		t.Fatalf("revoking one of two administrators: %d, grants left %d", code, held(first))
	}
	if code := f.decide(secondItem, "revoked"); code != http.StatusConflict {
		t.Errorf("revoking the last administrator: %d, want 409", code)
	}
	if decision, _ := f.itemState(secondItem); decision != "pending" || held(second) != 1 {
		t.Errorf("the last administrator: item %q, grants %d; want pending and 1", decision, held(second))
	}
	if code := f.decide(secondItem, "certified"); code != http.StatusOK {
		t.Errorf("certifying the last administrator: %d, want 200", code)
	}
}

// Two revocations of the last two administrators cannot both find the other
// still there.
func TestAttestationRevocationWaitsForAnotherRemovingAnAdministrator(t *testing.T) {
	f, cleanup := newAttFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	first, role, _ := f.adminGrant("att-first-admin")
	second, _, secondItem := f.adminGrant("att-second-admin")

	// The other revocation, held open after it has taken the lock and removed
	// the first administrator.
	ctx := context.Background()
	tx, err := f.db.Pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(f.ctx,
		`SELECT id FROM roles WHERE org_id = $1 AND name IN ('admin', 'super_admin') FOR NO KEY UPDATE`, f.orgA); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`, first, role); err != nil {
		t.Fatal(err)
	}

	done := make(chan int, 1)
	go func() { done <- f.decide(secondItem, "revoked") }()
	select {
	case code := <-done:
		t.Fatalf("the second revocation did not wait: %d", code)
	case <-time.After(time.Second):
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != http.StatusConflict {
		t.Errorf("after the other committed: %d, want 409", code)
	}
	if f.count(`SELECT count(*) FROM user_roles WHERE user_id = $1 AND role_id = $2`, second, role) != 1 {
		t.Error("the organization has no administrator left")
	}
}

// Bulk operations, lifecycle policies, posture remediation and the stale
// account recommendation keep the organization's last administrator, and say so.
func TestAccountActionsKeepTheLastAdministrator(t *testing.T) {
	f, cleanup := newAttFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	first, role, _ := f.adminGrant("act-first-admin")
	last, _, _ := f.adminGrant("act-last-admin")
	administrators := func() int {
		return f.count(`SELECT count(*) FROM (`+jitgrant.AdministratorsSQL+`) a`, f.orgA)
	}
	bulk := func(kind, params string, users ...string) (succeeded, failed int) {
		var op string
		if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO bulk_operations (org_id, type, status, total_items)
			VALUES ($1, $2, 'running', $3) RETURNING id::text`, f.orgA, kind, len(users)).Scan(&op); err != nil {
			t.Fatal(err)
		}
		f.svc.executeBulkOperation(f.orgA, op, kind, users, json.RawMessage(params))
		return f.count(`SELECT success_count FROM bulk_operations WHERE id = $1`, op),
			f.count(`SELECT error_count FROM bulk_operations WHERE id = $1`, op)
	}
	if ok, bad := bulk("disable_users", `{}`, first, last); ok != 1 || bad != 1 || administrators() != 1 {
		t.Fatalf("bulk disable of both administrators: %d done, %d refused, %d left; want 1 of each", ok, bad, administrators())
	}
	if ok, _ := bulk("delete_users", `{}`, last); ok != 0 {
		t.Error("bulk delete removed the last administrator")
	}
	if ok, _ := bulk("remove_role", `{"role_id":"`+role+`"}`, last); ok != 0 {
		t.Error("bulk remove_role removed the last administrator")
	}
	for _, action := range []string{"disable", "delete"} {
		f.svc.executeLifecyclePolicy(f.orgA, "00000000-0000-0000-0000-0000000000ff",
			LifecyclePolicy{Actions: json.RawMessage(`{"action":"` + action + `"}`)}, []AffectedUser{{ID: last}})
	}
	if out := f.svc.remediateFinding(f.ctx, f.orgA, "stale_accounts", "user", last); out.Resolved {
		t.Errorf("posture remediation: %+v, want the finding left open", out)
	}
	if administrators() != 1 {
		t.Fatal("the last administrator is gone")
	}
}
