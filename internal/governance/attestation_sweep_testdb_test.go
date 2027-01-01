package governance

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// attestationCampaign is an active attestation campaign due dueIn from now ("" for none).
func (f *campaignFixture) attestationCampaign(dueIn string, autoRevoke bool) string {
	f.t.Helper()
	return f.scalar(`INSERT INTO attestation_campaigns (org_id, name, campaign_type, status, due_date, auto_revoke_on_expiry, escalation_after_days)
		VALUES ($1, 'att ' || gen_random_uuid(), 'role_certification', 'active', NOW() + NULLIF($2, '')::interval, $3, 14)
		RETURNING id::text`, f.org, dueIn, autoRevoke)
}

// attestationItem is an item of the person's access, created age ago.
func (f *campaignFixture) attestationItem(campaign, resourceType, resourceID, reviewer, age string) string {
	f.t.Helper()
	return f.scalar(`INSERT INTO attestation_items (campaign_id, org_id, reviewer_id, user_id, resource_type, resource_id, resource_name, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $5, NOW() - $7::interval) RETURNING id::text`,
		campaign, f.org, reviewer, f.person, resourceType, resourceID, age)
}

func (f *campaignFixture) sweepAttestations() {
	f.s.checkAttestationCampaigns(orgctx.WithBypassRLS(context.Background()))
}

func (f *campaignFixture) attestationState(campaign, item string) string {
	f.t.Helper()
	return f.scalar(`SELECT c.status || ' ' || i.decision FROM attestation_items i
		JOIN attestation_campaigns c ON c.id = i.campaign_id WHERE c.id = $1 AND i.id = $2`, campaign, item)
}

func (f *campaignFixture) told(userID, title string) string {
	f.t.Helper()
	return f.count(`notifications WHERE user_id = $1 AND title = $2 AND channel = 'in_app'`, userID, title)
}

func TestAnAttestationCampaignClosesAtItsDueDate(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	general, revoke := jitRedis(t)
	f.s.redis = &database.RedisClient{Client: general, Revocation: revoke}

	open := f.attestationCampaign("1 day", true)
	openItem := f.attestationItem(open, "role", f.role, f.manager, "1 hour")
	kept := f.attestationCampaign("-1 second", false)
	keptItem := f.attestationItem(kept, "role", f.role, f.manager, "1 hour")
	f.sweepAttestations()
	if got := f.attestationState(open, openItem); got != "active pending" {
		t.Errorf("before the due date: %q, want active pending", got)
	}
	if got := f.attestationState(kept, keptItem) + " " + f.holds(); got != "expired pending 1/1" {
		t.Fatalf("due without auto-revoke: %q, want expired pending 1/1", got)
	}
	if got := f.scalar(`SELECT comments || ' ' || (completed_at IS NOT NULL)::text FROM attestation_items i
		JOIN attestation_campaigns c ON c.id = i.campaign_id WHERE i.id = $1`, keptItem); got != notDecidedNote+" true" {
		t.Errorf("the undecided item = %q", got)
	}
	f.sweepAttestations()
	if got := f.told(f.admin, "An attestation closed at its due date"); got != "1" {
		t.Errorf("the administrator was told %s times, want 1", got)
	}
	if _, cut := markerFor(t, revoke, f.person); cut {
		t.Error("tokens were cut with nothing revoked")
	}

	due := f.attestationCampaign("-1 second", true)
	role := f.attestationItem(due, "role", f.role, f.manager, "1 hour")
	group := f.attestationItem(due, "group", f.group, f.manager, "1 hour")
	certified := f.attestationItem(due, "role", f.role, f.manager, "1 hour")
	f.exec(`UPDATE attestation_items SET decision = 'certified' WHERE id = $1`, certified)
	adminRole := f.scalar(`SELECT id::text FROM roles WHERE org_id = $1 AND name = 'admin'`, f.org)
	f.exec(`DELETE FROM user_roles WHERE org_id = $1 AND role_id = $2 AND user_id <> $3`, f.org, adminRole, f.admin)
	last := f.scalar(`INSERT INTO attestation_items (campaign_id, org_id, user_id, resource_type, resource_id)
		VALUES ($1, $2, $3, 'role', $4) RETURNING id::text`, due, f.org, f.admin, adminRole)
	f.sweepAttestations()
	for item, want := range map[string]string{role: "expired revoked", group: "expired revoked", certified: "expired certified", last: "expired pending"} {
		if got := f.attestationState(due, item); got != want {
			t.Errorf("item %s: %q, want %q", item, got, want)
		}
	}
	if got := f.holds(); got != "0/0" {
		t.Errorf("after auto-revoke the grants are %s, want 0/0", got)
	}
	if got := f.count(`user_roles WHERE user_id = $1 AND role_id = $2`, f.admin, adminRole); got != "1" {
		t.Error("the due date removed the organization's last administrator")
	}
	if got := f.scalar(`SELECT (decided_at IS NOT NULL AND decided_by IS NULL)::text FROM attestation_items WHERE id = $1`, role); got != "true" {
		t.Error("an automatic revocation records a time and no person")
	}
	if _, cut := markerFor(t, revoke, f.person); !cut {
		t.Error("the revoked user's tokens were not cut")
	}
	if got := f.count(`ssf_pending_events WHERE subject_id = $1`, f.person); got == "0" {
		t.Error("the SSF receivers were not told")
	}
	if got := f.count(`audit_events WHERE action = 'attestation.revoked' AND target_id = $1`, f.person); got != "2" {
		t.Errorf("%s audit records, want 2", got)
	}
}

func TestAFailedAttestationRevocationLeavesTheCampaignOpen(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	due := f.attestationCampaign("-1 second", true)
	item := f.attestationItem(due, "group", f.group, f.manager, "1 hour")
	f.exec(`CREATE FUNCTION refuse_delete() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RAISE EXCEPTION ''refused''; END'`)
	f.exec(`CREATE TRIGGER refuse_delete BEFORE DELETE ON group_memberships FOR EACH ROW EXECUTE FUNCTION refuse_delete()`)
	f.sweepAttestations()
	if got := f.attestationState(due, item) + " " + f.holds(); got != "active pending 1/1" {
		t.Fatalf("a revocation the database refused: %q, want active pending 1/1", got)
	}
	f.exec(`DROP TRIGGER refuse_delete ON group_memberships`)
	f.sweepAttestations()
	if got := f.attestationState(due, item) + " " + f.holds(); got != "expired revoked 1/0" {
		t.Errorf("the next sweep: %q, want expired revoked 1/0", got)
	}
}

// A campaign overdue before due dates were acted on revokes nothing.
func TestAnAttestationOverdueAtTheUpgradeRevokesNothing(t *testing.T) {
	f, cleanup := newCampaignFixture(t, 290)
	if f == nil {
		return
	}
	defer cleanup()
	old := f.attestationCampaign("-30 days", true)
	item := f.attestationItem(old, "role", f.role, f.manager, "60 days")
	if err := migrations.NewMigrator(f.db.Pool.Raw(), zap.NewNop()).MigrateTo(context.Background(), -1); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	f.sweepAttestations()
	if got := f.attestationState(old, item) + " " + f.holds(); got != "expired pending 1/1" {
		t.Fatalf("an overdue campaign after the upgrade: %q, want expired pending 1/1", got)
	}
	if got := f.told(f.admin, "An overdue attestation was closed"); got != "1" {
		t.Errorf("the administrator was told %s times, want 1", got)
	}
}

func TestAttestationRemindersAndEscalation(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	soon := f.attestationCampaign("2 days", false) // reminder_days [7, 3, 1]
	f.attestationItem(soon, "role", f.role, f.manager, "20 days")
	decided := f.attestationItem(soon, "group", f.group, f.owner, "20 days")
	f.exec(`UPDATE attestation_items SET decision = 'certified' WHERE id = $1`, decided)
	later := f.attestationCampaign("30 days", false)
	young := f.attestationItem(later, "role", f.role, f.owner, "13 days")
	// Launched inside the reminder window: the launch notice is the first one.
	fresh := f.attestationCampaign("2 days", false)
	f.attestationItem(fresh, "role", f.role, f.person, "0 seconds")

	f.sweepAttestations()
	f.sweepAttestations()
	if got := f.told(f.manager, "An attestation is due"); got != "1" {
		t.Errorf("the reviewer with an item was reminded %s times, want 1", got)
	}
	if got := f.told(f.owner, "An attestation is due") + f.told(f.person, "An attestation is due"); got != "00" {
		t.Errorf("reminders to a reviewer with nothing pending, and to a newly told one = %s, want 00", got)
	}
	// The next threshold reminds again.
	f.exec(`UPDATE attestation_items SET reminded_at = NOW() - interval '3 days' WHERE campaign_id = $1`, soon)
	f.sweepAttestations()
	if got := f.told(f.manager, "An attestation is due"); got != "2" {
		t.Errorf("after the next threshold: %s reminders, want 2", got)
	}

	if got := f.told(f.admin, "Attestation items are overdue for a decision"); got != "1" {
		t.Errorf("the administrator was told of the old item %s times, want 1", got)
	}
	if got := f.scalar(`SELECT (escalated_at IS NULL)::text FROM attestation_items WHERE id = $1`, young); got != "true" {
		t.Error("an item younger than the escalation days was escalated")
	}
}

// A revocation at the due date queues the severing of the user's live circuits
// with the revocation, and an engagement does not write the application again.
func TestAnAttestationDueDateRevocationHolds(t *testing.T) {
	f, cleanup := newCampaignFixture(t, -1)
	if f == nil {
		return
	}
	defer cleanup()
	vendor := f.scalar(`INSERT INTO vendor_organizations (org_id, name) VALUES ($1, $2) RETURNING id::text`, f.org, "att-vendor-"+f.suffix)
	f.person = f.externalUser("att-external", vendor, f.manager)
	app := f.scalar(`INSERT INTO applications (org_id, name, client_id, type) VALUES ($1, $2, $2, 'web') RETURNING id::text`, f.org, "att-app-"+f.suffix)
	eng := f.scalar(`INSERT INTO vendor_engagements (org_id, vendor_org_id, title, starts_at, ends_at)
		VALUES ($1, $2, 'work', NOW() - interval '1 minute', NOW() + interval '1 day') RETURNING id::text`, f.org, vendor)
	f.exec(`INSERT INTO vendor_engagement_targets (engagement_id, org_id, target_type, target_id)
		VALUES ($1, $2, 'application', $3)`, eng, f.org, app)
	f.exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`, f.person, app, f.org)
	f.exec(`INSERT INTO vendor_engagement_app_grants (engagement_id, org_id, user_id, application_id, written_until)
		VALUES ($1, $2, $3, $4, NOW() + interval '1 day')`, eng, f.org, f.person, app)

	due := f.attestationCampaign("-1 second", true)
	item := f.attestationItem(due, "application", app, f.manager, "1 hour")
	f.sweepAttestations()
	if got := f.attestationState(due, item); got != "expired revoked" {
		t.Fatalf("after the due date: %q, want expired revoked", got)
	}
	if got := f.count(`vendor_access_exclusions WHERE engagement_id = $1 AND user_id = $2 AND target_id = $3`, eng, f.person, app); got != "1" {
		t.Errorf("%s exclusions, want 1", got)
	}
	if got := f.count(`vendor_engagement_app_grants WHERE user_id = $1`, f.person); got != "0" {
		t.Errorf("%s engagement grants left, want 0", got)
	}
	if got := f.scalar(`SELECT string_agg(reason || ' ' || COALESCE(attribute, ''), ',') FROM network_revocation_queue
		WHERE org_id = $1 AND user_id = $2`, f.org, f.person); got != "attestation app-"+app {
		t.Errorf("queued severance = %q", got)
	}
}
