package governance

import (
	"context"
	"errors"
	"strings"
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

// A revocation that was carried out is final: the access is gone, so no later
// decision may say it was kept. An item that took nothing away can still change.
func TestARevocationThatWasCarriedOutIsFinal(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin})
	review := *run.ReviewID
	item := func(user string) string {
		return f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, review, user)
	}
	revoked, kept := item(f.person), item(f.admin)
	path := "/reviews/" + review + "/items/"
	decide := func(id, decision string) int {
		return f.decide(f.admin, review, id, decision, "admin")
	}
	batch := func(decision string, ids ...string) int {
		code, _ := f.call(f.admin, "POST", path+"batch-decision",
			`{"item_ids":["`+strings.Join(ids, `","`)+`"],"decision":"`+decision+`"}`, "admin")
		return code
	}

	for _, d := range []string{"flagged", "approved"} {
		if got := decide(kept, d); got != 200 {
			t.Fatalf("%s on an item nothing was taken from: %d", d, got)
		}
	}
	if got := decide(revoked, "revoked"); got != 200 {
		t.Fatalf("revoke: %d", got)
	}
	for _, d := range []string{"approved", "flagged", "pending", "revoked"} {
		if got := decide(revoked, d); got != 409 {
			t.Errorf("%s after the revocation was carried out: %d, want 409", d, got)
		}
	}
	// A batch holding it changes nothing.
	if got := batch("flagged", kept, revoked); got != 409 {
		t.Errorf("a batch over a revoked item: %d, want 409", got)
	}
	got := f.scalar(`SELECT string_agg(decision, ' ' ORDER BY id = $1::uuid DESC) FROM review_items WHERE id IN ($1::uuid, $2::uuid)`, revoked, kept)
	if got != "revoked approved" {
		t.Errorf("decisions = %q, want revoked approved", got)
	}
	if got := f.holds(); got != "0/1" {
		t.Errorf("grants = %s, want 0/1", got)
	}
}

// A deadline that passes without auto-revoke closes the review with its run:
// what nobody decided is recorded as not decided, the access stays, and the
// administrators are told.
func TestADeadlineWithoutAutoRevokeClosesTheReview(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.manager})
	review := *run.ReviewID
	item := func(user string) string {
		return f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, review, user)
	}
	decided, open := item(f.admin), item(f.person)
	f.sweep()
	if got := f.decide(f.manager, review, decided, "approved"); got != 200 {
		t.Fatalf("a decision before the deadline: %d", got)
	}
	f.lapse(run)
	f.sweep()
	f.sweep()
	if got := f.status(run) + " " + f.scalar(`SELECT status FROM access_reviews WHERE id = $1`, review); got != "expired expired" {
		t.Fatalf("run and review = %s, want expired expired", got)
	}
	if got := f.decide(f.manager, review, open, "revoked"); got != 409 {
		t.Errorf("a decision after the deadline: %d, want 409", got)
	}
	note := func(id string) string {
		return f.scalar(`SELECT decision || '|' || COALESCE(comments, '') FROM review_items WHERE id = $1`, id)
	}
	if got := note(open); got != "pending|"+notDecidedNote {
		t.Errorf("the undecided item = %q", got)
	}
	if got := note(decided); got != "approved|" {
		t.Errorf("the decided item = %q", got)
	}
	if got := f.holds(); got != "1/1" {
		t.Errorf("grants = %s, want 1/1", got)
	}
	if got := f.count(`notifications WHERE user_id = $1 AND link = $2 AND channel = 'in_app'
		AND title = 'A certification closed at its deadline' AND body LIKE '%not decided%'`, f.admin, "/reviews/"+review); got != "1" {
		t.Errorf("the administrator was told %s times, want once", got)
	}
}

// A review an earlier deadline left open is closed by the next sweep, and one
// whose run has not ended stays open.
func TestAReviewItsEndedRunLeftOpenIsClosed(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	left := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.manager})
	running := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.manager})
	f.exec(`UPDATE campaign_runs SET status = 'expired' WHERE id = $1`, left.ID)
	f.sweep()
	status := func(run *CampaignRun) string {
		return f.scalar(`SELECT status FROM access_reviews WHERE id = $1`, *run.ReviewID)
	}
	if got := status(left) + " " + status(running); got != "expired in_progress" {
		t.Errorf("reviews = %q, want expired in_progress", got)
	}
	if got := f.count(`review_items WHERE review_id = $1 AND comments IS DISTINCT FROM $2`, *left.ReviewID, notDecidedNote); got != "0" {
		t.Errorf("%s items are not recorded as not decided", got)
	}
	if got := f.holds(); got != "1/1" {
		t.Errorf("grants = %s, want 1/1", got)
	}
}

// A value that decides nothing is refused, so it cannot keep an item's access
// past the deadline: auto-revoke still takes it.
func TestAValueThatDecidesNothingIsRefused(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.manager, AutoRevoke: true})
	review := *run.ReviewID
	item := f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, review, f.person)
	for _, d := range []string{"later", "pending", ""} {
		if got := f.decide(f.manager, review, item, d); got != 409 {
			t.Errorf("deciding %q: %d, want 409", d, got)
		}
		if code, _ := f.call(f.manager, "POST", "/reviews/"+review+"/items/batch-decision",
			`{"item_ids":["`+item+`"],"decision":"`+d+`"}`); code != 409 {
			t.Errorf("deciding %q in a batch: %d, want 409", d, code)
		}
	}
	f.lapse(run)
	f.sweep()
	if got := f.scalar(`SELECT decision FROM review_items WHERE id = $1`, item); got != "revoked" {
		t.Errorf("the item after the deadline = %q, want revoked", got)
	}
}

// A review is completed only once every item of it is decided.
func TestAReviewWithUndecidedItemsIsNotCompleted(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin})
	review := *run.ReviewID
	complete := func() (int, []byte) {
		return f.call(f.admin, "PATCH", "/reviews/"+review+"/status", `{"status":"completed"}`, "admin")
	}
	ids := strings.Split(f.scalar(`SELECT string_agg(id::text, ',') FROM review_items WHERE review_id = $1`, review), ",")
	if len(ids) < 2 {
		t.Fatalf("the review has %d items, want at least 2", len(ids))
	}
	for _, id := range ids[1:] {
		if got := f.decide(f.admin, review, id, "approved", "admin"); got != 200 {
			t.Fatalf("approve: %d", got)
		}
	}
	// Neither a pending item nor one holding no known decision is decided.
	for _, last := range []string{"", "later"} {
		if last != "" {
			f.exec(`UPDATE review_items SET decision = $2 WHERE id = $1`, ids[0], last)
		}
		if code, body := complete(); code != 409 {
			t.Fatalf("completing with an undecided item (%q): %d %s, want 409", last, code, body)
		}
	}
	if got := f.scalar(`SELECT status FROM access_reviews WHERE id = $1`, review); got != "in_progress" {
		t.Fatalf("the refused review is %q", got)
	}
	if got := f.decide(f.admin, review, ids[0], "flagged", "admin"); got != 200 {
		t.Fatalf("flag: %d", got)
	}
	if code, body := complete(); code != 200 {
		t.Fatalf("completing a decided review: %d %s", code, body)
	}
}
