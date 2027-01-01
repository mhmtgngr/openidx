package governance

import (
	"testing"
	"time"
)

// A reviewer's own items go to another administrator when the review is made,
// who is told and can keep them; with nobody else they stay where they are.
func TestAReviewersOwnItemsGoToAnotherAdministrator(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	// The installation's seeded administrator steps down, so that f.admin is
	// the only one until the test adds another.
	f.exec(`DELETE FROM user_roles WHERE org_id = $1 AND user_id <> $2
		AND role_id IN (SELECT id FROM roles WHERE org_id = $1 AND name IN ('admin', 'super_admin'))`, f.org, f.admin)

	// The item reviewer of each of user's items, "" for the review's own.
	assigned := func(review, user string) string {
		return f.scalar(`SELECT COALESCE(string_agg(DISTINCT COALESCE(reviewer_id::text, ''), ','), 'none')
			FROM review_items WHERE review_id = $1 AND user_id = $2`, review, user)
	}
	told := func(user, review string) string {
		return f.count(`notifications WHERE user_id = $1 AND link = $2 AND channel = 'in_app'`, user, "/reviews/"+review)
	}

	t.Run("a campaign with a named reviewer", func(t *testing.T) {
		run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.person})
		review := *run.ReviewID
		if got := assigned(review, f.person); got != f.admin {
			t.Fatalf("the reviewer's own items are assigned to %q, want the administrator %s", got, f.admin)
		}
		if got := assigned(review, f.admin); got != "" {
			t.Errorf("other people's items are assigned to %q, want the review's reviewer", got)
		}
		if got := told(f.admin, review); got != "1" {
			t.Errorf("the administrator was told %s times, want 1", got)
		}
		item := f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, review, f.person)
		if got := f.decide(f.admin, review, item, "approved", "admin"); got != 200 {
			t.Errorf("the administrator approving the reassigned item: %d, want 200", got)
		}
	})

	// The only administrator reviewing their own access keeps the item.
	t.Run("nobody else to give it to", func(t *testing.T) {
		run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin, Name: "alone " + f.suffix})
		if got := assigned(*run.ReviewID, f.admin); got != "" {
			t.Errorf("the only administrator's item is assigned to %q, want it left alone", got)
		}
	})

	second := f.user("ra-second-admin")
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id)
		SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = 'admin'`, second, f.org)

	t.Run("a manager campaign's unassigned items", func(t *testing.T) {
		run := f.run(ScheduledCampaign{ReviewerStrategy: "manager", Name: "managers " + f.suffix})
		review := *run.ReviewID
		reviewer := f.scalar(`SELECT reviewer_id::text FROM access_reviews WHERE id = $1`, review)
		other := second
		if reviewer == second {
			other = f.admin
		}
		if got := assigned(review, reviewer); got != other {
			t.Errorf("the reviewing administrator's own items are assigned to %q, want %s", got, other)
		}
		if got := told(other, review); got != "1" {
			t.Errorf("the other administrator was told %s times, want 1", got)
		}
		if got := assigned(review, f.person); got != f.manager {
			t.Errorf("the person's items are assigned to %q, want their manager", got)
		}
	})

	t.Run("a review made outside a campaign", func(t *testing.T) {
		review := &AccessReview{Name: "by hand " + f.suffix, Type: ReviewTypeUserAccess, ReviewerID: f.person,
			StartDate: time.Now(), EndDate: time.Now().Add(time.Hour)}
		if err := f.s.CreateAccessReview(f.ctx, review); err != nil {
			t.Fatal(err)
		}
		if err := f.s.UpdateReviewStatus(f.ctx, review.ID, ReviewStatusInProgress); err != nil {
			t.Fatal(err)
		}
		got := assigned(review.ID, f.person)
		if got != f.admin && got != second {
			t.Fatalf("the reviewer's own items are assigned to %q, want an administrator", got)
		}
		if n := told(got, review.ID); n != "1" {
			t.Errorf("that administrator was told %s times, want 1", n)
		}
	})
}
