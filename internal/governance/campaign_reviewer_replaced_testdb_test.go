package governance

import "testing"

// A named reviewer disabled after the campaign was saved: the run goes to an
// administrator, and both the notice and the run say so.
func TestARunSaysItsNamedReviewerWasReplaced(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	const note = `%named reviewer can no longer review%`
	for _, kind := range []ReviewType{ReviewTypeUserAccess, ReviewTypeVendorAccess} {
		named := f.user("cd-named-" + string(kind))
		c := ScheduledCampaign{Name: "named " + string(kind), Type: string(kind), DurationDays: 7,
			ReviewerStrategy: "specific_user", ReviewerID: &named}
		if err := f.s.CreateCampaign(f.ctx, &c); err != nil {
			t.Fatalf("%s: create: %v", kind, err)
		}
		run := func() (*CampaignRun, string) {
			t.Helper()
			r, err := f.s.RunCampaign(f.ctx, c.ID)
			if err != nil {
				t.Fatalf("%s: run: %v", kind, err)
			}
			return r, f.scalar(`SELECT reviewer_id::text FROM access_reviews WHERE id = $1`, *r.ReviewID)
		}
		first, reviewer := run()
		if reviewer != named || first.ReviewerReplaced {
			t.Errorf("%s: an able reviewer: reviewer %s replaced %v", kind, reviewer, first.ReviewerReplaced)
		}
		f.exec(`UPDATE users SET enabled = false WHERE id = $1`, named)
		later, reviewer := run()
		isAdmin := f.count(`user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = $1 AND r.name IN ('admin','super_admin')`, reviewer) != "0"
		if reviewer == named || !isAdmin || !later.ReviewerReplaced {
			t.Errorf("%s: a disabled reviewer: reviewer %s replaced %v, want the administrator", kind, reviewer, later.ReviewerReplaced)
		}
		runs, err := f.s.GetCampaignRuns(f.ctx, c.ID)
		if err != nil || len(runs) != 2 {
			t.Fatalf("%s: runs %d %v", kind, len(runs), err)
		}
		for _, r := range runs {
			if r.ReviewerReplaced != (r.ID == later.ID) {
				t.Errorf("%s: run record %s replaced %v", kind, r.ID, r.ReviewerReplaced)
			}
		}
		// A vendor review with no item tells nobody.
		if kind == ReviewTypeUserAccess {
			if got := f.count(`notifications WHERE user_id = $1 AND channel = 'in_app' AND body LIKE $2`, reviewer, note); got != "1" {
				t.Errorf("notices saying the reviewer was replaced = %s, want 1", got)
			}
			if got := f.count(`notifications WHERE user_id = $1 AND body LIKE $2`, named, note); got != "0" {
				t.Errorf("the able reviewer was told of a replacement %s times", got)
			}
		}
	}
}
