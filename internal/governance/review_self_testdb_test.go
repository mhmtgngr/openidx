package governance

import (
	"encoding/json"
	"testing"
)

// Nobody keeps their own access by deciding on it: approving or flagging it is
// refused, for an administrator and for the named reviewer, while revoking it
// and deciding on other people's access work. The organization's only
// administrator may keep theirs, and the audit event says so.
func TestAReviewerCannotKeepTheirOwnAccess(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.person})
	review := *run.ReviewID
	item := func(user string) string {
		return f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, review, user)
	}
	own, others := item(f.person), item(f.admin)
	path := "/reviews/" + review + "/items/"
	decision := func(id string) string { return f.scalar(`SELECT decision FROM review_items WHERE id = $1`, id) }
	batch := func(caller, d string, ids []string, roles ...string) (int, int, []string) {
		body, _ := json.Marshal(map[string]any{"item_ids": ids, "decision": d})
		code, raw := f.call(caller, "POST", path+"batch-decision", string(body), roles...)
		var out struct {
			Count   int      `json:"count"`
			Refused []string `json:"refused"`
			Reason  string   `json:"refused_reason"`
		}
		_ = json.Unmarshal(raw, &out)
		if (len(out.Refused) > 0) != (out.Reason == errSelfReview.Error()) {
			t.Errorf("refused %v with reason %q", out.Refused, out.Reason)
		}
		return code, out.Count, out.Refused
	}

	// A second administrator, so neither case below is the only one.
	second := f.user("sr-second-admin")
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id)
		SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = 'admin'`, second, f.org)

	for _, d := range []string{"approved", "flagged"} {
		if got := f.decide(f.person, review, own, d); got != 403 {
			t.Errorf("the named reviewer, %s on their own access: %d, want 403", d, got)
		}
		if got := f.decide(f.admin, review, others, d, "admin"); got != 403 {
			t.Errorf("an administrator, %s on their own access: %d, want 403", d, got)
		}
	}
	code, count, refused := batch(f.person, "approved", []string{own, others})
	if code != 200 || count != 1 || len(refused) != 1 || refused[0] != own {
		t.Errorf("a batch holding the reviewer's own item: %d, count %d, refused %v", code, count, refused)
	}
	if got := decision(own) + " " + decision(others); got != "pending approved" {
		t.Errorf("decisions = %q, want pending approved", got)
	}
	if got := f.decide(f.person, review, own, "revoked"); got != 200 || decision(own) != "revoked" {
		t.Errorf("revoking one's own access: %d, item %s", got, decision(own))
	}

	// With the second administrator gone, the first is the only one.
	f.exec(`DELETE FROM user_roles WHERE org_id = $1 AND user_id <> $2
		AND role_id IN (SELECT id FROM roles WHERE org_id = $1 AND name IN ('admin', 'super_admin'))`, f.org, f.admin)
	if got := f.decide(f.admin, review, others, "flagged", "admin"); got != 200 {
		t.Fatalf("the only administrator on their own access: %d, want 200", got)
	}
	if code, count, refused := batch(f.admin, "approved", []string{others}, "admin"); code != 200 || count != 1 || len(refused) != 0 {
		t.Errorf("the only administrator in a batch: %d, count %d, refused %v", code, count, refused)
	}
	if got := f.count(`audit_events WHERE org_id = $1 AND actor_id = $2 AND details->>'self_review' = 'true'`, f.org, f.admin); got != "2" {
		t.Errorf("%s audit events mark a self-review, want 2", got)
	}
}
