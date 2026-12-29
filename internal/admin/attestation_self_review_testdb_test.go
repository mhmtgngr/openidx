package admin

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
)

// selfReviewFixture is newAttFixture with a role held by holders and an item
// per holder, run through the handlers as any caller.
type selfReviewFixture struct {
	*attFixture
	role, campaign string
}

func newSelfReviewFixture(t *testing.T) (*selfReviewFixture, func()) {
	t.Helper()
	f, cleanup := newAttFixture(t)
	if f == nil {
		return nil, cleanup
	}
	x := &selfReviewFixture{attFixture: f}
	x.scan(&x.role, `INSERT INTO roles (org_id, name) VALUES ($1, 'att-held') RETURNING id::text`, f.orgA)
	return x, cleanup
}

func (x *selfReviewFixture) scan(dst *string, q string, args ...any) {
	x.t.Helper()
	if err := x.db.Pool.QueryRow(x.ctx, q, args...).Scan(dst); err != nil {
		x.t.Fatalf("query (%s): %v", q, err)
	}
}

func (x *selfReviewFixture) admin(name string) string {
	x.t.Helper()
	var role string
	x.scan(&role, `INSERT INTO roles (org_id, name) VALUES ($1, 'admin')
		ON CONFLICT (org_id, name) DO UPDATE SET name = excluded.name RETURNING id::text`, x.orgA)
	user := x.seedUser(name, x.orgA, true)
	x.holds(user, role)
	return user
}

// as runs a handler for caller and answers the status and the body.
func (x *selfReviewFixture) as(caller, role string, params gin.Params, body any, fn func(*gin.Context)) (int, map[string]any) {
	x.t.Helper()
	w := x.call(x.orgA, http.MethodPost, "/", params, body, func(c *gin.Context) {
		c.Set("roles", []string{role})
		c.Set("user_id", caller)
		fn(c)
	})
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (x *selfReviewFixture) item(campaign, subject, reviewer string) (id string) {
	x.t.Helper()
	x.scan(&id, `INSERT INTO attestation_items (campaign_id, org_id, reviewer_id, user_id, resource_type, resource_id, resource_name)
		VALUES ($1, $2, $3, $4, 'role', $5, 'att-held') RETURNING id::text`, campaign, x.orgA, reviewer, subject, x.role)
	return id
}

func (x *selfReviewFixture) decideAs(caller, role, item string) int {
	x.t.Helper()
	code, _ := x.as(caller, role, gin.Params{{Key: "id", Value: x.campaignA}, {Key: "itemId", Value: item}},
		map[string]string{"decision": "certified"}, x.svc.handleDecideAttestationItem)
	return code
}

// launchFor launches a specific_user campaign over the organization's role
// grants and answers it and the response.
func (x *selfReviewFixture) launchFor(picked string) (string, map[string]any) {
	x.t.Helper()
	var campaign string
	x.scan(&campaign, `INSERT INTO attestation_campaigns (org_id, name, campaign_type, reviewer_strategy, reviewer_id, status)
		VALUES ($1, 'self', 'role_certification', 'specific_user', $2, 'draft') RETURNING id::text`, x.orgA, picked)
	code, out := x.as(picked, "admin", gin.Params{{Key: "id", Value: campaign}}, nil, x.svc.handleLaunchAttestationCampaign)
	if code != http.StatusOK {
		x.t.Fatalf("launch: %d %v", code, out)
	}
	return campaign, out
}

func (x *selfReviewFixture) reviewerOf(campaign, subject string) (id string) {
	x.t.Helper()
	x.scan(&id, `SELECT COALESCE(reviewer_id::text, '') FROM attestation_items WHERE campaign_id = $1 AND user_id = $2 LIMIT 1`, campaign, subject)
	return id
}

func TestAttestationLaunchNeverAssignsTheSubject(t *testing.T) {
	x, cleanup := newSelfReviewFixture(t)
	if x == nil {
		return
	}
	defer cleanup()
	picked := x.seedUser("att-picked", x.orgA, true)
	holder := x.seedUser("att-holder", x.orgA, true)
	x.holds(picked, x.role)
	x.holds(holder, x.role)

	// No administrator at all: the picked user's own item has no reviewer.
	campaign, out := x.launchFor(picked)
	if got := x.reviewerOf(campaign, picked); got != "" || out["items_unassigned"] != float64(1) {
		t.Errorf("nobody else: reviewer %q, response %v; want unassigned and items_unassigned 1", got, out)
	}
	if got := x.reviewerOf(campaign, holder); got != picked {
		t.Errorf("another person's item: reviewer %q, want the picked user", got)
	}

	other := x.admin("att-other-admin")
	campaign, out = x.launchFor(picked)
	if got := x.reviewerOf(campaign, picked); got != other {
		t.Errorf("own item: reviewer %q, want the administrator", got)
	}
	// The administrator's own grant has nobody else who is an administrator.
	if got := x.reviewerOf(campaign, other); got != picked || out["items_unassigned"] != float64(0) {
		t.Errorf("the administrator's item: reviewer %q, response %v", got, out)
	}
}

func TestAttestationDelegationNeverAssignsTheSubject(t *testing.T) {
	x, cleanup := newSelfReviewFixture(t)
	if x == nil {
		return
	}
	defer cleanup()
	subject := x.seedUser("att-subject", x.orgA, true)
	item := x.item(x.campaignA, subject, x.userA2)
	delegate := func() map[string]any {
		t.Helper()
		code, out := x.as(x.userA2, "admin", gin.Params{{Key: "id", Value: x.campaignA}, {Key: "itemId", Value: item}},
			map[string]string{"delegate_to": subject}, x.svc.handleDelegateAttestationItem)
		if code != http.StatusOK {
			t.Fatalf("delegate: %d %v", code, out)
		}
		return out
	}

	if out := delegate(); out["reviewer_id"] != nil {
		t.Errorf("no administrator: %v, want unassigned", out)
	}
	if _, reviewer := x.itemState(item); reviewer != "" {
		t.Errorf("no administrator: reviewer %q, want none", reviewer)
	}
	other := x.admin("att-other-admin")
	if out := delegate(); out["reviewer_id"] != other {
		t.Errorf("delegating to the subject: %v, want the administrator", out)
	}
	if _, reviewer := x.itemState(item); reviewer != other {
		t.Errorf("reviewer %q, want the administrator", reviewer)
	}
}

func TestAttestationSubjectCannotDecideTheirOwnItem(t *testing.T) {
	x, cleanup := newSelfReviewFixture(t)
	if x == nil {
		return
	}
	defer cleanup()
	first := x.admin("att-first-admin")
	second := x.admin("att-second-admin")
	plain := x.seedUser("att-plain", x.orgA, true)

	// A reviewer who is the subject, from before this rule: refused, and the
	// item moves to an administrator.
	item := x.item(x.campaignA, plain, plain)
	if code := x.decideAs(plain, "user", item); code != http.StatusForbidden {
		t.Errorf("the subject as reviewer: %d, want 403", code)
	}
	if decision, reviewer := x.itemState(item); decision != "pending" || reviewer != first {
		t.Errorf("after the refusal: %q with reviewer %q, want pending with the administrator", decision, reviewer)
	}
	if n := x.count(`SELECT count(*) FROM audit_events WHERE org_id = $1 AND actor_id = $2 AND target_id = $2
		AND action = 'attestation.reassigned' AND details->>'attestation_item_id' = $3 AND details->>'delegated_to' = $4`,
		x.orgA, plain, item, first); n != 1 {
		t.Errorf("the move recorded %d times, want 1", n)
	}
	if code := x.decideAs(first, "admin", item); code != http.StatusOK {
		t.Errorf("the administrator: %d, want 200", code)
	}

	own := x.item(x.campaignA, second, first)
	if code := x.decideAs(second, "admin", own); code != http.StatusForbidden {
		t.Errorf("an administrator on their own access: %d, want 403", code)
	}
	if decision, reviewer := x.itemState(own); decision != "pending" || reviewer != first {
		t.Errorf("after the refusal: %q with reviewer %q", decision, reviewer)
	}

	// The only administrator may, and the audit event says it was their own.
	// An administrator of another organization is not another one here.
	if _, err := x.db.Pool.Exec(x.ctx, `WITH r AS (INSERT INTO roles (org_id, name) VALUES ($1, 'admin')
		ON CONFLICT (org_id, name) DO UPDATE SET name = excluded.name RETURNING id)
		INSERT INTO user_roles (user_id, role_id, org_id) SELECT $2, id, $1 FROM r`, x.orgB, x.userB); err != nil {
		t.Fatal(err)
	}
	if _, err := x.db.Pool.Exec(x.ctx, `UPDATE users SET enabled = false WHERE id = $1`, first); err != nil {
		t.Fatal(err)
	}
	if code := x.decideAs(second, "admin", own); code != http.StatusOK {
		t.Errorf("the only administrator: %d, want 200", code)
	}
	if n := x.count(`SELECT count(*) FROM audit_events WHERE org_id = $1 AND actor_id = $2
		AND details->>'attestation_item_id' = $3 AND details->>'self_review' = 'true'`, x.orgA, second, own); n != 1 {
		t.Errorf("self-review recorded %d times, want 1", n)
	}
	// Somebody who is not an administrator is never the only one.
	theirs := x.item(x.campaignA, plain, plain)
	if code := x.decideAs(plain, "user", theirs); code != http.StatusForbidden {
		t.Errorf("a non-administrator subject: %d, want 403", code)
	}
}
