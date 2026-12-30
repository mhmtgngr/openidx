package admin

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
)

// A decision and a delegation each write who did it, to what and why, and one
// whose audit event cannot be written does not happen.
func TestAttestationDecisionAndDelegationAreAudited(t *testing.T) {
	f, cleanup := newAttFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	const actor = "00000000-0000-0000-0000-000000000001" // f.call's caller
	exec := func(q string) {
		t.Helper()
		if _, err := f.db.Pool.Exec(f.ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	events := func(action string) int {
		return f.count(`SELECT count(*) FROM audit_events WHERE org_id = $1 AND action = $2 AND actor_id = $3
			AND details->>'attestation_item_id' = $4 AND details->>'reason' = 'no longer needed'`,
			f.orgA, action, actor, f.itemA)
	}
	adminEntries := func(action string) int {
		return f.count(`SELECT count(*) FROM admin_audit_log WHERE org_id = $1 AND action = $2 AND actor_id::text = $3
			AND target_id = $4 AND after_state->>'reason' = 'no longer needed'`, f.orgA, action, actor, f.itemA)
	}
	delegate := func(to string) int {
		return f.call(f.orgA, http.MethodPost, "/", gin.Params{{Key: "id", Value: f.campaignA}, {Key: "itemId", Value: f.itemA}},
			map[string]string{"delegate_to": to, "reason": "no longer needed"}, f.svc.handleDelegateAttestationItem).Code
	}

	exec(`ALTER TABLE audit_events RENAME TO audit_events_hidden`)
	delegated, decided := delegate(f.userA2), f.decide(f.itemA, "certified")
	exec(`ALTER TABLE audit_events_hidden RENAME TO audit_events`)
	if delegated != http.StatusInternalServerError || decided != http.StatusInternalServerError {
		t.Errorf("without the audit log: delegate %d, decide %d, want 500 and 500", delegated, decided)
	}
	if decision, reviewer := f.itemState(f.itemA); decision != "pending" || reviewer != f.origReviewA {
		t.Errorf("unaudited changes: decision %q, reviewer %q", decision, reviewer)
	}

	if code := delegate(f.userB); code != http.StatusBadRequest || events("attestation.delegated") != 0 {
		t.Errorf("a refused delegation: %d, events %d", code, events("attestation.delegated"))
	}
	if code := delegate(f.userA2); code != http.StatusOK {
		t.Fatalf("delegate: %d", code)
	}
	if events("attestation.delegated") != 1 || adminEntries("attestation.delegated") != 1 {
		t.Errorf("delegation: audit events %d, admin log %d, want 1 and 1",
			events("attestation.delegated"), adminEntries("attestation.delegated"))
	}
	if code := f.decide(f.itemA, "certified"); code != http.StatusOK {
		t.Fatalf("decide: %d", code)
	}
	if events("attestation.certified") != 1 || adminEntries("attestation.certified") != 1 {
		t.Errorf("decision: audit events %d, admin log %d, want 1 and 1",
			events("attestation.certified"), adminEntries("attestation.certified"))
	}
	if code := f.decide(f.itemA, "revoked"); code != http.StatusNotFound || events("attestation.revoked") != 0 {
		t.Errorf("a second decision: %d, events %d", code, events("attestation.revoked"))
	}
}
