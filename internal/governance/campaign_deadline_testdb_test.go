package governance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// campaignFixture is an organization with an administrator, a manager, an owner
// of one role and a person who reports to the manager and holds that role and a
// group. Campaigns run against it on a fully migrated database.
type campaignFixture struct {
	*vendorFixture
	manager, owner, person string
}

func newCampaignFixture(t *testing.T, upTo int) (*campaignFixture, func()) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		return nil, nil
	}
	bg := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(bg, upTo); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const org = "00000000-0000-0000-0000-000000000010"
	f := &campaignFixture{vendorFixture: &vendorFixture{t: t, db: db, org: org,
		ctx: orgctx.With(bg, orgctx.Org{ID: org}), suffix: fmt.Sprintf("%d", time.Now().UnixNano()),
		s: newCampaignService(db)}}
	f.admin, f.manager, f.owner, f.person = f.user("cd-admin"), f.user("cd-manager"), f.user("cd-owner"), f.user("cd-person")
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id)
		SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = 'admin'`, f.admin, org)
	f.exec(`UPDATE users SET manager_id = $2 WHERE id = $1`, f.person, f.manager)
	f.role = f.scalar(`INSERT INTO roles (org_id, name, description) VALUES ($1, $2, 'r') RETURNING id::text`, org, "cd-role-"+f.suffix)
	f.group = f.scalar(`INSERT INTO groups (org_id, name) VALUES ($1, $2) RETURNING id::text`, org, "cd-group-"+f.suffix)
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, f.person, f.role, org)
	f.exec(`INSERT INTO group_memberships (user_id, group_id, org_id) VALUES ($1, $2, $3)`, f.person, f.group, org)
	f.exec(`INSERT INTO entitlement_metadata (org_id, entitlement_type, entitlement_id, owner_id) VALUES ($1, 'role', $2, $3)`,
		org, f.role, f.owner)
	return f, cleanup
}

func newCampaignService(db *database.PostgresDB) *Service {
	return &Service{db: db, config: &config.Config{}, logger: zap.NewNop()}
}

func (f *campaignFixture) run(c ScheduledCampaign) *CampaignRun {
	f.t.Helper()
	if c.Name == "" {
		c.Name = "campaign " + f.suffix
	}
	if c.Type == "" {
		c.Type = string(ReviewTypeUserAccess)
	}
	if c.DurationDays == 0 {
		c.DurationDays = 7
	}
	if err := f.s.CreateCampaign(f.ctx, &c); err != nil {
		f.t.Fatalf("create campaign: %v", err)
	}
	run, err := f.s.RunCampaign(f.ctx, c.ID)
	if err != nil {
		f.t.Fatalf("run campaign (%s): %v", c.ReviewerStrategy, err)
	}
	return run
}

func (f *campaignFixture) lapse(run *CampaignRun) {
	f.t.Helper()
	f.exec(`UPDATE campaign_runs SET deadline = NOW() - interval '1 second' WHERE id = $1`, run.ID)
}

// sweep runs the deadline sweep the way the scheduler does: with no
// organization in the context.
func (f *campaignFixture) sweep() {
	f.s.checkCampaignDeadlines(orgctx.WithBypassRLS(context.Background()))
}

func (f *campaignFixture) status(run *CampaignRun) string {
	f.t.Helper()
	return f.scalar(`SELECT status FROM campaign_runs WHERE id = $1`, run.ID)
}

func (f *campaignFixture) holds() string {
	f.t.Helper()
	return f.count(`user_roles WHERE user_id = $1 AND role_id = $2`, f.person, f.role) + "/" +
		f.count(`group_memberships WHERE user_id = $1`, f.person)
}

func TestACampaignDeadlineIsProcessedAndAutoRevokeEndsTheGrant(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	kept := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin})
	f.lapse(kept)
	f.sweep()
	if got := f.status(kept); got != "expired" {
		t.Fatalf("a lapsed run without auto_revoke is %q, want expired", got)
	}
	if got := f.holds(); got != "1/1" {
		t.Fatalf("without auto_revoke the grants are %s, want 1/1", got)
	}

	open := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin, AutoRevoke: true})
	f.sweep()
	if got := f.status(open) + " " + f.holds(); got != "in_progress 1/1" {
		t.Fatalf("a run before its deadline: %s, want in_progress 1/1", got)
	}

	f.lapse(open)
	f.sweep()
	if got := f.status(open); got != "expired" {
		t.Fatalf("a lapsed run is %q, want expired", got)
	}
	// A user access review lists role assignments, so the role is gone and the
	// group membership, which was no item of it, stays.
	if got := f.holds(); got != "0/1" {
		t.Fatalf("after auto_revoke the grants are %s, want 0/1", got)
	}
	if got := f.count(`review_items WHERE review_id = $1 AND decision = 'pending' AND user_id = $2`, *open.ReviewID, f.person); got != "0" {
		t.Fatalf("%s items are still pending", got)
	}
	if got := f.count(`user_roles ur JOIN roles r ON r.id = ur.role_id JOIN users u ON u.id = ur.user_id AND u.enabled
		WHERE ur.org_id = $1 AND r.name = 'admin'`, f.org); got == "0" {
		t.Fatal("the deadline removed the organization's last administrator")
	}

	// The sweep reaches another organization's run too.
	other := f.scalar(`INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id::text`, "cd-other-"+f.suffix)
	mine := f.ctx
	f.ctx = orgctx.With(context.Background(), orgctx.Org{ID: other})
	campaign := f.scalar(`INSERT INTO certification_campaigns (org_id, name, type, schedule, reviewer_strategy, status)
		VALUES ($1, 'theirs', 'user_access', 'once', 'manager', 'active') RETURNING id::text`, other)
	theirs := &CampaignRun{ID: f.scalar(`INSERT INTO campaign_runs (org_id, campaign_id, deadline)
		VALUES ($1, $2, NOW() - interval '1 second') RETURNING id::text`, other, campaign)}
	f.sweep()
	if got := f.status(theirs); got != "expired" {
		t.Fatalf("another organization's lapsed run is %q, want expired", got)
	}
	f.ctx = mine
}

func TestACampaignReviewerIsResolvedByItsStrategy(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	reviewerOf := func(run *CampaignRun, kind string) string {
		t.Helper()
		return f.scalar(`SELECT COALESCE(i.reviewer_id, r.reviewer_id)::text FROM review_items i JOIN access_reviews r ON r.id = i.review_id
			WHERE i.review_id = $1 AND i.user_id = $2 AND i.resource_type = $3`, *run.ReviewID, f.person, kind)
	}
	isAdmin := func(id string) bool {
		t.Helper()
		return f.count(`user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.user_id = $1 AND r.name IN ('admin','super_admin')`, id) != "0"
	}

	run := f.run(ScheduledCampaign{ReviewerStrategy: "manager"})
	if got := reviewerOf(run, "role"); got != f.manager {
		t.Fatalf("manager strategy: reviewer %s, want the manager", got)
	}
	// The owner has no manager: an administrator decides.
	if got := f.scalar(`SELECT COALESCE(i.reviewer_id, r.reviewer_id)::text FROM review_items i JOIN access_reviews r ON r.id = i.review_id
		WHERE i.review_id = $1 AND i.user_id = $2 LIMIT 1`, *run.ReviewID, f.admin); !isAdmin(got) {
		t.Fatalf("manager strategy without a manager: reviewer %s is not an administrator", got)
	}

	// The manager reads and decides their report's items, and no one else's.
	item := f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 AND resource_type = 'role'`, *run.ReviewID, f.person)
	other := f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2 LIMIT 1`, *run.ReviewID, f.admin)
	path := "/reviews/" + *run.ReviewID + "/items/"
	if code, body := f.call(f.manager, "POST", path+other+"/decision", `{"decision":"approved"}`); code != 403 {
		t.Fatalf("manager deciding another person's item: %d %s", code, body)
	}
	if code, body := f.call(f.owner, "POST", path+item+"/decision", `{"decision":"approved"}`); code != 403 {
		t.Fatalf("a stranger deciding the item: %d %s", code, body)
	}
	if code, body := f.call(f.manager, "POST", path+item+"/decision", `{"decision":"approved"}`); code != 200 {
		t.Fatalf("manager deciding their report's item: %d %s", code, body)
	}

	run = f.run(ScheduledCampaign{ReviewerStrategy: "app_owner"})
	if got := reviewerOf(run, "role"); got != f.owner {
		t.Fatalf("app_owner strategy: reviewer %s, want the role's recorded owner", got)
	}
	if got := reviewerOf(run, "role"); got == f.person || isAdmin(got) {
		t.Fatalf("app_owner strategy fell back for an owned role: %s", got)
	}

	reviewers := "cd-reviewers-" + f.suffix
	certifier := f.user("cd-certifier")
	f.exec(`INSERT INTO roles (org_id, name, description) VALUES ($1, $2, 'r')`, f.org, reviewers)
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id) SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = $3`,
		certifier, f.org, reviewers)
	nobody := "cd-nobody-" + f.suffix
	for _, strategy := range []string{"role", "role_based"} {
		run = f.run(ScheduledCampaign{ReviewerStrategy: strategy, ReviewerRole: &reviewers})
		if got := reviewerOf(run, "role"); got != certifier {
			t.Fatalf("%s strategy: reviewer %s, want the role's holder", strategy, got)
		}
		for _, role := range []*string{&nobody, nil} {
			run = f.run(ScheduledCampaign{ReviewerStrategy: strategy, ReviewerRole: role})
			if got := reviewerOf(run, "role"); !isAdmin(got) {
				t.Fatalf("%s strategy without a holder: reviewer %s, want an administrator", strategy, got)
			}
		}
	}
	if got := f.count(`certification_campaigns WHERE org_id = $1 AND reviewer_strategy = 'role_based'`, f.org); got != "0" {
		t.Fatalf("%s campaigns were stored as role_based", got)
	}
	// A row written before the rename still runs, reviewed by the role's holder.
	old := f.scalar(`INSERT INTO certification_campaigns (org_id, name, description, type, schedule, reviewer_strategy, reviewer_role, duration_days, status)
		VALUES ($1, 'old', '', 'user_access', 'once', 'role_based', $2, 7, 'active') RETURNING id::text`, f.org, reviewers)
	oldRun, err := f.s.RunCampaign(f.ctx, old)
	if err != nil {
		t.Fatalf("run a role_based row: %v", err)
	}
	if got := f.scalar(`SELECT reviewer_id::text FROM access_reviews WHERE id = $1`, *oldRun.ReviewID); got != certifier {
		t.Fatalf("role_based row: reviewer %s, want the role's holder", got)
	}
}

// A run that was already overdue when the deadlines began to be processed is
// closed, and nobody loses access by the upgrade.
func TestARunOverdueBeforeTheUpgradeIsClosedWithoutRevoking(t *testing.T) {
	f, cleanup := newCampaignFixture(t, 286)
	if f == nil {
		return
	}
	defer cleanup()

	old := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin, AutoRevoke: true, GracePeriodDays: 7})
	f.lapse(old)
	if err := migrations.NewMigrator(f.db.Pool.Raw(), zap.NewNop()).MigrateTo(context.Background(), -1); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	// A run whose review could not be closed is left for the next sweep, which
	// tells the administrators.
	f.exec(`ALTER TABLE access_reviews ADD CONSTRAINT test_unclosable CHECK (status <> 'expired') NOT VALID`)
	f.sweep()
	if got := f.status(old) + " " + f.holds(); got != "in_progress 1/1" {
		t.Fatalf("a run whose review did not close: %s, want in_progress 1/1", got)
	}
	f.exec(`ALTER TABLE access_reviews DROP CONSTRAINT test_unclosable`)
	f.sweep()
	f.sweep()
	if got := f.status(old) + " " + f.holds(); got != "expired 1/1" {
		t.Fatalf("the overdue run: %s, want expired 1/1", got)
	}
	if got := f.count(`review_items WHERE review_id = $1 AND decision <> 'pending'`, *old.ReviewID); got != "0" {
		t.Fatalf("%s items were decided", got)
	}
	if got := f.scalar(`SELECT status FROM access_reviews WHERE id = $1`, *old.ReviewID); got != "expired" {
		t.Fatalf("the review is %q, want expired", got)
	}
	// Beside what the run told them as its reviewer.
	if got := f.count(`notifications WHERE user_id = $1 AND link = $2 AND title = 'An overdue certification was closed'`,
		f.admin, "/reviews/"+*old.ReviewID); got != "1" {
		t.Fatalf("the administrator was told of the closing %s times, want 1", got)
	}

	// A run whose deadline passes after the upgrade is revoked as configured.
	later := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin, AutoRevoke: true})
	f.lapse(later)
	f.exec(`UPDATE campaign_runs SET deadline = NOW() WHERE id = $1`, later.ID)
	time.Sleep(20 * time.Millisecond)
	f.sweep()
	if got := f.status(later) + " " + f.holds(); got != "expired 0/1" {
		t.Fatalf("a run lapsed after the upgrade: %s, want expired 0/1", got)
	}
}

// Auto-revoke waits for the campaign's grace period after the deadline, in
// which a reviewer may still decide; a run without auto-revoke has none to wait
// for.
func TestAutoRevokeWaitsForTheGracePeriod(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	open := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin, AutoRevoke: true, GracePeriodDays: 2})
	f.exec(`UPDATE campaign_runs SET deadline = NOW() - interval '47 hours' WHERE id = $1`, open.ID)
	f.sweep()
	if got := f.status(open) + " " + f.holds(); got != "in_progress 1/1" {
		t.Fatalf("inside the grace period: %s, want in_progress 1/1", got)
	}
	f.exec(`UPDATE campaign_runs SET deadline = NOW() - interval '49 hours' WHERE id = $1`, open.ID)
	f.sweep()
	if got := f.status(open) + " " + f.holds(); got != "expired 0/1" {
		t.Fatalf("after the grace period: %s, want expired 0/1", got)
	}

	kept := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.admin, GracePeriodDays: 2})
	f.lapse(kept)
	f.sweep()
	if got := f.status(kept); got != "expired" {
		t.Fatalf("a lapsed run without auto_revoke is %q, want expired", got)
	}
}

// A campaign that states no duration gets the default one: its run may not be
// past its deadline when it starts, which would auto-revoke unreviewed.
func TestACampaignWithoutADurationIsNotDueAtOnce(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	check := func(name string, run *CampaignRun) {
		t.Helper()
		f.sweep()
		if got := f.status(run) + " " + f.holds(); got != "in_progress 1/1" {
			t.Errorf("%s: %s, want in_progress 1/1", name, got)
		}
		if days := time.Until(run.Deadline).Hours() / 24; days < 29 || days > 31 {
			t.Errorf("%s: the deadline is %.1f days away, want 30", name, days)
		}
	}
	check("created with a negative duration", f.run(ScheduledCampaign{ReviewerStrategy: "manager", AutoRevoke: true, DurationDays: -1}))

	// A row stored before durations were checked.
	old := f.scalar(`INSERT INTO certification_campaigns (org_id, name, description, type, schedule, reviewer_strategy, auto_revoke, duration_days, status)
		VALUES ($1, 'old', '', 'user_access', 'once', 'manager', true, 0, 'active') RETURNING id::text`, f.org)
	run, err := f.s.RunCampaign(f.ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	check("stored without a duration", run)
}

// A campaign that names its reviewer is refused when that person cannot review,
// rather than saved and handed to an administrator.
func TestACampaignNamingAReviewerWhoCannotReviewIsRefused(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()

	other := f.scalar(`INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id::text`, "cd-rv-"+f.suffix)
	mine := f.ctx
	f.ctx = orgctx.With(context.Background(), orgctx.Org{ID: other})
	foreign := f.scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		other, "cd-foreign-"+f.suffix)
	f.ctx = mine
	disabled := f.user("cd-disabled")
	f.exec(`UPDATE users SET enabled = false WHERE id = $1`, disabled)

	body := func(reviewer string) string {
		return `{"name":"rv","type":"user_access","schedule":"once","reviewer_strategy":"specific_user"` + reviewer + `}`
	}
	for name, reviewer := range map[string]string{
		"none":      ``,
		"empty":     `,"reviewer_id":""`,
		"not an id": `,"reviewer_id":"someone"`,
		"unknown":   `,"reviewer_id":"00000000-0000-0000-0000-0000000000ee"`,
		"disabled":  `,"reviewer_id":"` + disabled + `"`,
		"foreign":   `,"reviewer_id":"` + foreign + `"`,
	} {
		if code, out := f.call(f.admin, "POST", "/campaigns", body(reviewer), "admin"); code != 400 {
			t.Errorf("create, reviewer %s: %d %s, want 400", name, code, out)
		}
		vendor := strings.Replace(body(reviewer), "user_access", "vendor_access", 1)
		if code, out := f.call(f.admin, "POST", "/campaigns", strings.Replace(vendor, "once", "annual", 1), "admin"); code != 400 {
			t.Errorf("create a vendor access campaign, reviewer %s: %d %s, want 400", name, code, out)
		}
	}
	if got := f.count(`certification_campaigns WHERE org_id = $1 AND name = 'rv'`, f.org); got != "0" {
		t.Errorf("%s refused campaigns were stored", got)
	}
	if code, out := f.call(f.admin, "POST", "/campaigns", body(`,"reviewer_id":"`+f.manager+`"`), "admin"); code != 201 {
		t.Fatalf("an enabled member: %d %s", code, out)
	}

	// An update is held to the same.
	id := f.scalar(`SELECT id::text FROM certification_campaigns WHERE org_id = $1 AND name = 'rv' LIMIT 1`, f.org)
	c, err := f.s.GetCampaign(f.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	c.ReviewerID = &disabled
	var refused campaignRefusal
	if err := f.s.UpdateCampaign(f.ctx, c); !errors.As(err, &refused) {
		t.Errorf("update to a disabled reviewer: %v, want a refusal", err)
	}
	c.ReviewerID = &f.owner
	if err := f.s.UpdateCampaign(f.ctx, c); err != nil {
		t.Errorf("update to an enabled member: %v", err)
	}
}

// A reviewer's revocation, single or in a batch, never takes away the
// organization's last administrator: the answer is a refusal, the item stays
// undecided and the role stays. One of two administrators can be revoked.
func TestAnAccessReviewRevocationKeepsTheLastAdministrator(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	f.exec(`DELETE FROM user_roles ur USING roles r WHERE r.id = ur.role_id AND ur.org_id = $1
		AND r.name IN ('admin', 'super_admin') AND ur.user_id <> $2`, f.org, f.admin)
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id)
		SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = 'admin'`, f.owner, f.org)
	run := f.run(ScheduledCampaign{ReviewerStrategy: "specific_user", ReviewerID: &f.manager})
	item := func(user string) string {
		return f.scalar(`SELECT i.id::text FROM review_items i JOIN roles r ON r.id::text = i.resource_id::text
			WHERE i.review_id = $1 AND i.user_id = $2 AND r.name = 'admin'`, *run.ReviewID, user)
	}
	first, last := item(f.owner), item(f.admin)
	other := f.scalar(`SELECT id::text FROM review_items WHERE review_id = $1 AND user_id = $2`, *run.ReviewID, f.person)
	if err := f.s.SubmitReviewDecision(f.ctx, *run.ReviewID, first, ReviewDecisionRevoked, "left", f.manager); err != nil {
		t.Fatalf("revoking one of two administrators: %v", err)
	}
	_, batchErr := f.s.BatchSubmitDecisions(f.ctx, *run.ReviewID, []string{other, last}, ReviewDecisionRevoked, "left", f.manager)
	for name, err := range map[string]error{
		"single": f.s.SubmitReviewDecision(f.ctx, *run.ReviewID, last, ReviewDecisionRevoked, "left", f.manager),
		"batch":  batchErr,
	} {
		var refused decisionRefusal
		if !errors.As(err, &refused) {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	if got := f.count(`review_items WHERE id = $1 AND decision = 'pending'`, last); got != "1" {
		t.Error("the refused item is decided")
	}
	if got := f.count(`user_roles ur JOIN roles r ON r.id = ur.role_id WHERE ur.org_id = $1 AND r.name = 'admin'`, f.org); got != "1" {
		t.Errorf("%s administrators left, want 1", got)
	}
	if got := f.count(`network_revocation_queue WHERE user_id = $1`, f.person) + f.count(`network_revocation_queue WHERE user_id = $1`, f.owner); got != "01" {
		t.Errorf("network revocations queued for the rolled-back and the committed decision: %s, want 01", got)
	}
}
