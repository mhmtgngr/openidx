package governance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A review that is over takes no decision, whatever its type, and an open one
// does.
func TestAClosedReviewTakesNoDecision(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin})
	review := *run.ReviewID
	item := f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, review, f.person)
	path := "/reviews/" + review + "/items/"
	single := func() int {
		code, _ := f.call(f.admin, "POST", path+item+"/decision", `{"decision":"revoked"}`)
		return code
	}
	batch := func() int {
		code, _ := f.call(f.admin, "POST", path+"batch-decision", `{"item_ids":["`+item+`"],"decision":"revoked"}`)
		return code
	}

	for _, status := range []string{"completed", "expired", "canceled", "pending"} {
		f.exec(`UPDATE access_reviews SET status = $2 WHERE id = $1`, review, status)
		if got := single(); got != 409 {
			t.Errorf("a decision on a %s review: %d, want 409", status, got)
		}
		if got := batch(); got != 409 {
			t.Errorf("a batch decision on a %s review: %d, want 409", status, got)
		}
	}
	if got := f.holds(); got != "1/1" {
		t.Fatalf("a refused revoke changed the grants: %s", got)
	}

	f.exec(`UPDATE access_reviews SET status = 'in_progress' WHERE id = $1`, review)
	if code, body := f.call(f.admin, "POST", path+item+"/decision", `{"decision":"approved"}`); code != 200 {
		t.Fatalf("a decision on an open review: %d %s", code, body)
	}
	if got := batch(); got != 200 {
		t.Fatalf("a batch decision on an open review: %d", got)
	}
}

// The deadline job closing a review and a decision cannot both win.
func TestADecisionDoesNotRaceTheDeadline(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin, AutoRevoke: true})
	review := *run.ReviewID
	items := func(user string) string {
		return f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, review, user)
	}

	// What the deadline revoked stays revoked while it is still working.
	revoked := items(f.person)
	if err := f.s.autoRevokeItem(f.ctx, f.org, review, revoked); err != nil {
		t.Fatalf("auto-revoke: %v", err)
	}
	if code, body := f.call(f.admin, "POST", "/reviews/"+review+"/items/"+revoked+"/decision", `{"decision":"approved"}`); code != 409 {
		t.Errorf("approving what the deadline revoked: %d %s, want 409", code, body)
	}

	// A decision made while the review is being closed waits, and is refused.
	open := items(f.admin)
	tx, err := f.db.Pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(f.ctx, `UPDATE access_reviews SET status = 'expired' WHERE id = $1 AND org_id = $2`, review, f.org); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- f.s.SubmitReviewDecision(orgctx.With(context.Background(), orgctx.Org{ID: f.org}),
			review, open, ReviewDecisionApproved, "", f.admin)
	}()
	time.Sleep(500 * time.Millisecond)
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, errReviewClosed) {
		t.Errorf("a decision on a review that closed under it: %v, want the refusal", err)
	}
}
