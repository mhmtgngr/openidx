package admin

import (
	"net/http"
	"testing"
)

// A reviewer's revocation queues the severing of the user's live circuits for
// every kind of access that opens one, resyncs their overlay identities, and
// keeps a vendor engagement from writing the application again. A certification
// does none of it, and nor does a revocation that is refused.
func TestAReviewerAttestationRevocationHolds(t *testing.T) {
	f, cleanup := newAttFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	seed := func(q string, args ...any) (id string) {
		t.Helper()
		if err := f.db.Pool.QueryRow(f.ctx, q, args...).Scan(&id); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
		return id
	}
	vendor := seed(`INSERT INTO vendor_organizations (org_id, name) VALUES ($1, 'att-vendor') RETURNING id::text`, f.orgA)
	user := seed(`INSERT INTO users (org_id, username, email, user_type, vendor_org_id, sponsor_user_id, account_expires_at, account_status)
		VALUES ($1, 'att-external', 'att-external@att.test', 'external', $2, $3, NOW() + interval '30 days', 'active')
		RETURNING id::text`, f.orgA, vendor, f.userA2)
	app := seed(`INSERT INTO applications (org_id, name, client_id, type) VALUES ($1, 'att-app', 'att-app', 'web') RETURNING id::text`, f.orgA)
	group := seed(`INSERT INTO groups (org_id, name) VALUES ($1, 'att-group') RETURNING id::text`, f.orgA)
	role := seed(`INSERT INTO roles (org_id, name) VALUES ($1, 'att-role') RETURNING id::text`, f.orgA)
	eng := seed(`INSERT INTO vendor_engagements (org_id, vendor_org_id, title, starts_at, ends_at)
		VALUES ($1, $2, 'work', NOW() - interval '1 minute', NOW() + interval '1 day') RETURNING id::text`, f.orgA, vendor)
	seed(`INSERT INTO vendor_engagement_targets (engagement_id, org_id, target_type, target_id)
		VALUES ($1, $2, 'application', $3) RETURNING engagement_id::text`, eng, f.orgA, app)
	item := func(kind, resource string) string {
		return seed(`INSERT INTO attestation_items (campaign_id, org_id, user_id, resource_type, resource_id, resource_name)
			VALUES ($1, $2, $3, $4, $5, 'x') RETURNING id::text`, f.campaignA, f.orgA, user, kind, resource)
	}
	queued := func() int {
		return f.count(`SELECT count(*) FROM network_revocation_queue WHERE org_id = $1 AND user_id = $2 AND reason = 'attestation'`, f.orgA, user)
	}

	if code := f.decide(item("group", group), "certified"); code != http.StatusOK || queued() != 0 {
		t.Fatalf("certifying: %d, %d severances queued", code, queued())
	}
	for n, i := range []string{item("application", app), item("group", group), item("role", role), item("entitlement", role)} {
		if code := f.decide(i, "revoked"); code != http.StatusOK || queued() != n+1 {
			t.Errorf("revocation %d: %d, %d severances queued", n+1, code, queued())
		}
	}
	if got := f.count(`SELECT count(*) FROM vendor_access_exclusions WHERE engagement_id = $1 AND user_id = $2 AND target_id = $3`, eng, user, app); got != 1 {
		t.Errorf("%d exclusions, want 1", got)
	}

	_, _, lastAdmin := f.adminGrant("att-only-admin")
	before := f.count(`SELECT count(*) FROM network_revocation_queue`)
	if code := f.decide(lastAdmin, "revoked"); code != http.StatusConflict {
		t.Fatalf("revoking the last administrator: %d, want 409", code)
	}
	if after := f.count(`SELECT count(*) FROM network_revocation_queue`); after != before {
		t.Errorf("a refused revocation queued a severance: %d to %d", before, after)
	}
}
