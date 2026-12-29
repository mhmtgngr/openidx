package governance

import "testing"

// Each person a campaign run gives something to decide is told once, and
// nobody else is.
func TestACampaignRunTellsItsReviewers(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	told := func(run *CampaignRun, userID string) string {
		return f.count(`notifications WHERE user_id = $1 AND org_id = $2 AND channel = 'in_app' AND link = $3`,
			userID, f.org, "/reviews/"+*run.ReviewID)
	}

	// The manager decides the person's two role items; the items of people
	// with no manager are the administrator's.
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id)
		SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = 'user'`, f.person, f.org)
	run := f.run(ScheduledCampaign{ReviewerStrategy: "manager"})
	if got := told(run, f.manager); got != "1" {
		t.Errorf("the manager was told %s times, want once", got)
	}
	admin := f.scalar(`SELECT reviewer_id::text FROM access_reviews WHERE id = $1`, *run.ReviewID)
	if got := told(run, admin); got != "1" {
		t.Errorf("the review's reviewer was told %s times, want once", got)
	}
	for _, other := range []string{f.person, f.owner} {
		if got := told(run, other); got != "0" {
			t.Errorf("somebody with nothing to decide was told %s times", got)
		}
	}

	// A named reviewer of the whole review, told again for a second run.
	run = f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.owner})
	if got := told(run, f.owner); got != "1" {
		t.Errorf("the named reviewer was told %s times, want once", got)
	}
	if got := told(run, f.manager); got != "0" {
		t.Errorf("the manager, who reviews nothing in this run, was told %s times", got)
	}

	// A run with nothing to decide tells nobody.
	f.exec(`DELETE FROM group_memberships WHERE org_id = $1`, f.org)
	run = f.run(ScheduledCampaign{Type: string(ReviewTypeApplicationAccess), ReviewerStrategy: "specific_user", ReviewerID: &f.owner})
	if run.TotalItems != 0 {
		t.Fatalf("the run has %d items, want none", run.TotalItems)
	}
	if got := told(run, f.owner); got != "0" {
		t.Errorf("a reviewer of an empty run was told %s times", got)
	}
}

// A vendor access campaign tells the one person it names, and the sponsors
// when it names nobody.
func TestAVendorCampaignTellsItsNamedReviewer(t *testing.T) {
	f, cleanup := newVendorFixture(t)
	if f == nil {
		return
	}
	defer cleanup()

	for _, tc := range []struct {
		name     string
		campaign ScheduledCampaign
		want     string
	}{
		{"specific user", ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin}, "1/0"},
		{"sponsor", ScheduledCampaign{ReviewerStrategy: "sponsor"}, "0/1"},
	} {
		tc.campaign.Name, tc.campaign.Type = tc.name, string(ReviewTypeVendorAccess)
		if err := f.s.CreateCampaign(f.ctx, &tc.campaign); err != nil {
			t.Fatal(err)
		}
		run, err := f.s.RunCampaign(f.ctx, tc.campaign.ID)
		if err != nil {
			t.Fatal(err)
		}
		told := func(userID string) string {
			return f.count(`notifications WHERE user_id = $1 AND org_id = $2 AND link = $3`,
				userID, f.org, "/reviews/"+*run.ReviewID)
		}
		if got := told(f.admin) + "/" + told(f.sponsor); got != tc.want {
			t.Errorf("%s: the named user/the sponsor were told %s times, want %s", tc.name, got, tc.want)
		}
	}
}
