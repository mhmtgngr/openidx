package governance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/appaccess"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/externalid"
	"github.com/openidx/openidx/internal/migrations"
	"github.com/openidx/openidx/internal/pamgrant"
)

// vendorFixture is one vendor identity holding one grant of every kind, beside
// an internal user holding the same and another organization's vendor.
type vendorFixture struct {
	t   *testing.T
	db  *database.PostgresDB
	ctx context.Context
	s   *Service
	org string

	suffix                                       string
	sponsor, stranger, admin, vendor, vendorOrg  string
	orphan, internal, otherOrg, otherVendorUser  string
	app, entry, secret, group, role, service     string
	engagement, device, publishedTarget, session string
}

func (f *vendorFixture) scalar(q string, args ...interface{}) string {
	f.t.Helper()
	var v string
	if err := f.db.Pool.QueryRow(f.ctx, q, args...).Scan(&v); err != nil {
		f.t.Fatalf("(%s): %v", q, err)
	}
	return v
}

func (f *vendorFixture) exec(q string, args ...interface{}) {
	f.t.Helper()
	if _, err := f.db.Pool.Exec(f.ctx, q, args...); err != nil {
		f.t.Fatalf("(%s): %v", q, err)
	}
}

func (f *vendorFixture) count(q string, args ...interface{}) string {
	f.t.Helper()
	return f.scalar("SELECT count(*)::text FROM "+q, args...)
}

func (f *vendorFixture) user(name string) string {
	f.t.Helper()
	return f.scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		f.org, name+"-"+f.suffix)
}

func (f *vendorFixture) externalUser(name, vendorOrg, sponsor string) string {
	f.t.Helper()
	return f.scalar(`
		INSERT INTO users (org_id, username, email, user_type, vendor_org_id, sponsor_user_id, account_expires_at, account_status)
		VALUES ($1, $2::text, $2::text || '@supplier.example.test', 'external', $3, $4, NOW() + interval '30 days', 'active')
		RETURNING id::text`, f.org, name+"-"+f.suffix, vendorOrg, sponsor)
}

// grantAll gives userID one live grant of each kind that is a row of theirs.
func (f *vendorFixture) grantAll(userID string) {
	f.t.Helper()
	f.exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`, userID, f.app, f.org)
	f.exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions, expires_at)
		VALUES ($1, $2, 'user', $3, ARRAY['connect'], NOW() + interval '1 day')`, f.org, f.entry, userID)
	f.exec(`INSERT INTO vault_access_grants (org_id, secret_id, principal_type, principal_id, actions, expires_at)
		VALUES ($1, $2, 'user', $3, ARRAY['reveal'], NOW() + interval '1 day')`, f.org, f.secret, userID)
	f.exec(`INSERT INTO group_memberships (user_id, group_id, org_id) VALUES ($1, $2, $3)`, userID, f.group, f.org)
	f.exec(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, userID, f.role, f.org)
	f.exec(`INSERT INTO access_requests (org_id, requester_id, resource_type, resource_id, resource_name, status, expires_at)
		VALUES ($1, $2, 'network_service', $3, 'svc', 'fulfilled', NOW() + interval '1 day')`, f.org, userID, f.service)
}

func newVendorFixture(t *testing.T) (*vendorFixture, func()) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		return nil, nil
	}
	bg := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(bg, -1); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	gin.SetMode(gin.TestMode)
	const org = "00000000-0000-0000-0000-000000000010"
	f := &vendorFixture{t: t, db: db, org: org, ctx: orgctx.With(bg, orgctx.Org{ID: org}),
		suffix: fmt.Sprintf("%d", time.Now().UnixNano()),
		s:      &Service{db: db, config: &config.Config{}, logger: zap.NewNop()}}
	n := func(s string) string { return s + "-" + f.suffix }

	f.sponsor, f.stranger, f.admin, f.internal = f.user("vr-sponsor"), f.user("vr-stranger"), f.user("vr-admin"), f.user("vr-internal")
	gone := f.user("vr-gone-sponsor")
	f.vendorOrg = f.scalar(`INSERT INTO vendor_organizations (org_id, name, closed_list, default_sponsor_user_id, require_engagement)
		VALUES ($1, $2, true, $3, false) RETURNING id::text`, org, n("vr-acme"), f.sponsor)
	f.vendor = f.externalUser("vr-vendor", f.vendorOrg, f.sponsor)
	f.orphan = f.externalUser("vr-orphan", f.vendorOrg, gone)
	f.exec(`UPDATE users SET enabled = false WHERE id = $1`, gone)

	f.app = f.scalar(`INSERT INTO applications (org_id, name, client_id, type) VALUES ($1, $2, $2, 'web') RETURNING id::text`, org, n("vr-app"))
	f.entry = f.scalar(`INSERT INTO pam_entries (org_id, name, entry_type, hostname, port)
		VALUES ($1, $2, 'ssh', 'target.example.test', 22) RETURNING id::text`, org, n("vr-entry"))
	f.secret = f.scalar(`INSERT INTO vault_secrets (org_id, name) VALUES ($1, $2) RETURNING id::text`, org, n("vr-secret"))
	f.group = f.scalar(`INSERT INTO groups (org_id, name, external_allowed) VALUES ($1, $2, true) RETURNING id::text`, org, n("vr-group"))
	f.role = f.scalar(`SELECT id::text FROM roles WHERE org_id = $1 AND name = 'user'`, org)
	f.service = f.scalar(`INSERT INTO ziti_services (org_id, ziti_id, name, host, port) VALUES ($1, $2, $2, 'target.example.test', 22) RETURNING id::text`,
		org, n("vr-svc"))
	f.device = n("vr-device")
	f.engagement = f.scalar(`INSERT INTO vendor_engagements (org_id, vendor_org_id, sponsor_user_id, title, starts_at, ends_at, member_user_ids)
		VALUES ($1, $2, $3, 'work', NOW() - interval '1 hour', NOW() + interval '1 day', ARRAY[$4::uuid]) RETURNING id::text`,
		org, f.vendorOrg, f.sponsor, f.vendor)
	f.exec(`INSERT INTO vendor_engagement_targets (engagement_id, org_id, target_type, target_id) VALUES ($1, $2, 'device', $3)`,
		f.engagement, org, f.device)
	f.publishedTarget = f.scalar(`INSERT INTO vendor_org_targets (org_id, vendor_org_id, target_type, target_id)
		VALUES ($1, $2, 'application', $3) RETURNING id::text`, org, f.vendorOrg, f.app)

	f.grantAll(f.vendor)
	f.grantAll(f.internal)
	f.exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`, f.orphan, f.app, org)
	f.exec(`INSERT INTO oauth_refresh_tokens (token, client_id, user_id, expires_at, org_id)
		VALUES ($1, $2, $3, NOW() + interval '1 day', $4)`, n("vr-refresh"), n("vr-app"), f.vendor, org)
	f.session = f.scalar(`INSERT INTO pam_entry_sessions (org_id, entry_id, user_id, protocol, status, admin_bypass)
		VALUES ($1, $2, $3, 'ssh', 'active', '{}') RETURNING id::text`, org, f.entry, f.vendor)

	// Another organization's vendor, holding an application of its own.
	f.otherOrg = f.scalar(`INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id::text`, n("vr-other"))
	octx := orgctx.With(bg, orgctx.Org{ID: f.otherOrg})
	mine := f.ctx
	f.ctx = octx
	theirSponsor := f.scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		f.otherOrg, n("vr-their-sponsor"))
	theirVendor := f.scalar(`INSERT INTO vendor_organizations (org_id, name) VALUES ($1, $2) RETURNING id::text`, f.otherOrg, n("vr-theirs"))
	f.otherVendorUser = f.scalar(`
		INSERT INTO users (org_id, username, email, user_type, vendor_org_id, sponsor_user_id, account_expires_at, account_status)
		VALUES ($1, $2::text, $2::text || '@other.example.test', 'external', $3, $4, NOW() + interval '30 days', 'active')
		RETURNING id::text`, f.otherOrg, n("vr-their-user"), theirVendor, theirSponsor)
	theirApp := f.scalar(`INSERT INTO applications (org_id, name, client_id, type) VALUES ($1, $2, $2, 'web') RETURNING id::text`,
		f.otherOrg, n("vr-their-app"))
	f.exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`, f.otherVendorUser, theirApp, f.otherOrg)
	f.ctx = mine
	return f, cleanup
}

func (f *vendorFixture) call(caller, method, path, body string, roles ...string) (int, []byte) {
	f.t.Helper()
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.org}))
		c.Set("user_id", caller)
		c.Set("roles", append([]string{}, roles...))
		c.Next()
	})
	r.GET("/reviews", f.s.handleListReviews)
	r.GET("/reviews/:id", f.s.handleGetReview)
	r.PATCH("/reviews/:id/status", f.s.handleUpdateReviewStatus)
	r.GET("/reviews/:id/items", f.s.handleListReviewItems)
	r.POST("/reviews/:id/items/:itemId/decision", f.s.handleSubmitDecision)
	r.POST("/reviews/:id/items/batch-decision", f.s.handleBatchDecision)
	r.POST("/campaigns", f.s.handleCreateCampaign)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(w, req)
	return w.Code, w.Body.Bytes()
}

func (f *vendorFixture) campaign(autoRevoke bool) (*ScheduledCampaign, *CampaignRun) {
	f.t.Helper()
	c := &ScheduledCampaign{Name: "vendors " + f.suffix, Type: string(ReviewTypeVendorAccess), AutoRevoke: autoRevoke}
	if err := f.s.CreateCampaign(f.ctx, c); err != nil {
		f.t.Fatalf("create campaign: %v", err)
	}
	run, err := f.s.RunCampaign(f.ctx, c.ID)
	if err != nil {
		f.t.Fatalf("run campaign: %v", err)
	}
	return c, run
}

// items returns the review's items keyed by "user kind".
func (f *vendorFixture) items(caller, reviewID string, roles ...string) map[string]ReviewItem {
	f.t.Helper()
	code, body := f.call(caller, http.MethodGet, "/reviews/"+reviewID+"/items?limit=500", "", roles...)
	if code != http.StatusOK {
		f.t.Fatalf("items as %v: %d %s", roles, code, body)
	}
	var list []ReviewItem
	if err := json.Unmarshal(body, &list); err != nil {
		f.t.Fatalf("items body: %v %s", err, body)
	}
	out := map[string]ReviewItem{}
	for _, i := range list {
		out[i.UserID+" "+i.ResourceType] = i
	}
	return out
}

func (f *vendorFixture) decide(caller, reviewID, itemID, decision string, roles ...string) int {
	f.t.Helper()
	code, _ := f.call(caller, http.MethodPost, "/reviews/"+reviewID+"/items/"+itemID+"/decision",
		`{"decision":"`+decision+`"}`, roles...)
	return code
}

// held says, per kind, whether the enforcement point still sees userID's grant.
func (f *vendorFixture) held(userID string) map[string]bool {
	f.t.Helper()
	app, err := appaccess.Allowed(f.ctx, f.db, userID, f.org, f.app)
	if err != nil {
		f.t.Fatalf("appaccess: %v", err)
	}
	pam, err := pamgrant.Holds(f.ctx, f.db.Pool, f.org, f.entry, userID, nil, "connect")
	if err != nil {
		f.t.Fatalf("pamgrant: %v", err)
	}
	device, err := externalid.EngagementFor(f.ctx, f.db.Pool, f.org, userID, "device", f.device)
	if err != nil {
		f.t.Fatalf("engagement: %v", err)
	}
	return map[string]bool{
		"application": app,
		"pam_entry":   pam,
		"vault_access": f.count(`vault_access_grants WHERE principal_id = $1 AND (expires_at IS NULL OR expires_at > NOW())`,
			userID) != "0",
		"group": f.count(`group_memberships WHERE user_id = $1`, userID) != "0",
		"role":  f.count(`user_roles WHERE user_id = $1`, userID) != "0",
		"network_service": f.count(`access_requests WHERE requester_id = $1 AND resource_type = 'network_service'
			AND status = 'fulfilled' AND expires_at > NOW()`, userID) != "0",
		"device": device.Covered(),
	}
}

var vendorKinds = []string{"application", "device", "group", "network_service", "pam_entry", "role", "vault_access"}

func TestAVendorAccessReviewListsEveryGrantAndOnlyTheSponsorOrAnAdministratorDecides(t *testing.T) {
	f, cleanup := newVendorFixture(t)
	if f == nil {
		return
	}
	defer cleanup()

	_, run := f.campaign(false)
	review := *run.ReviewID
	all := f.items(f.admin, review, "admin")

	want := []string{f.orphan + " application", " vendor_target"}
	for _, k := range vendorKinds {
		want = append(want, f.vendor+" "+k)
	}
	sort.Strings(want)
	got := []string{}
	for k := range all {
		got = append(got, k)
	}
	sort.Strings(got)
	// The internal user's and the other organization's grants are not listed.
	if !slices.Equal(got, want) || run.TotalItems != len(want) {
		t.Fatalf("items = %v (%d), want %v", got, run.TotalItems, want)
	}
	reviewerOf := func(key string) string {
		return f.scalar(`SELECT COALESCE(reviewer_id::text, '') FROM review_items WHERE id = $1`, all[key].ID)
	}
	if reviewerOf(f.vendor+" pam_entry") != f.sponsor || reviewerOf(" vendor_target") != f.sponsor {
		t.Errorf("the vendor's items and target should go to the sponsor")
	}
	if got := reviewerOf(f.orphan + " application"); got != "" {
		t.Errorf("an identity whose sponsor cannot sign in should go to an administrator, got reviewer %s", got)
	}

	// The sponsor reads their own items and not the one with no sponsor.
	mine := f.items(f.sponsor, review, "user")
	if len(mine) != len(want)-1 {
		t.Errorf("the sponsor reads %d items, want %d", len(mine), len(want)-1)
	}
	code, body := f.call(f.sponsor, http.MethodGet, "/reviews?limit=500", "", "user")
	if code != http.StatusOK || !strings.Contains(string(body), review) {
		t.Errorf("the sponsor's review list: %d %s", code, body)
	}
	for name, who := range map[string]string{"the vendor": f.vendor, "a stranger": f.stranger, "another vendor user": f.orphan} {
		if code, _ := f.call(who, http.MethodGet, "/reviews/"+review+"/items", "", "user"); code != http.StatusNotFound {
			t.Errorf("%s reads the items: %d, want 404", name, code)
		}
		for _, k := range []string{f.vendor + " pam_entry", " vendor_target"} {
			if code := f.decide(who, review, all[k].ID, "approved", "user"); code != http.StatusForbidden {
				t.Errorf("%s decides %s: %d, want 403", name, k, code)
			}
		}
	}
	// Not even when named as the item's or the review's reviewer.
	f.exec(`UPDATE review_items SET reviewer_id = $1 WHERE id = $2`, f.vendor, all[f.vendor+" group"].ID)
	if code := f.decide(f.vendor, review, all[f.vendor+" group"].ID, "approved", "user"); code != http.StatusForbidden {
		t.Errorf("a vendor named as reviewer decides: %d, want 403", code)
	}
	f.exec(`UPDATE review_items SET reviewer_id = $1 WHERE id = $2`, f.sponsor, all[f.vendor+" group"].ID)
	if code := f.decide(f.sponsor, review, all[f.orphan+" application"].ID, "revoked", "user"); code != http.StatusForbidden {
		t.Errorf("a sponsor decides an item that is not theirs: %d, want 403", code)
	}
	batch := `{"item_ids":["` + all[f.vendor+" group"].ID + `","` + all[f.orphan+" application"].ID + `"],"decision":"revoked"}`
	if code, _ := f.call(f.sponsor, http.MethodPost, "/reviews/"+review+"/items/batch-decision", batch, "user"); code != http.StatusForbidden {
		t.Errorf("a batch holding another's item: %d, want 403", code)
	}

	// Approve keeps every grant.
	for _, k := range vendorKinds {
		if code := f.decide(f.sponsor, review, all[f.vendor+" "+k].ID, "approved", "user"); code != http.StatusOK {
			t.Fatalf("approve %s: %d", k, code)
		}
	}
	for k, ok := range f.held(f.vendor) {
		if !ok {
			t.Errorf("approved %s is gone", k)
		}
	}

	// Revoke ends each, and only that one holder's.
	for _, k := range vendorKinds {
		if code := f.decide(f.sponsor, review, all[f.vendor+" "+k].ID, "revoked", "user"); code != http.StatusOK {
			t.Fatalf("revoke %s: %d", k, code)
		}
		if f.held(f.vendor)[k] {
			t.Errorf("revoked %s is still held", k)
		}
	}
	for k, ok := range f.held(f.internal) {
		if k != "device" && !ok {
			t.Errorf("the internal user's %s was touched", k)
		}
	}
	if n := f.count(`oauth_refresh_tokens WHERE user_id = $1`, f.vendor); n != "0" {
		t.Errorf("%s refresh tokens of the revoked application remain", n)
	}
	lapsed, err := pamgrant.LapsedSessions(f.ctx, f.db.Pool, 8*time.Hour, 100)
	if err != nil {
		t.Fatalf("lapsed sessions: %v", err)
	}
	if !slices.ContainsFunc(lapsed, func(l pamgrant.LapsedSession) bool { return l.ID == f.session && l.Reason == "grant_ended" }) {
		t.Errorf("the live session resting on the revoked grant is not marked to end: %+v", lapsed)
	}
	if n := f.count(`network_revocation_queue WHERE user_id = $1 AND attribute LIKE 'jit-%'`, f.vendor); n != "1" {
		t.Errorf("network grant removals queued = %s, want 1", n)
	}

	// The published target: revoked by its sponsor, closed to the vendor.
	f.exec(`INSERT INTO vendor_engagement_targets (engagement_id, org_id, target_type, target_id) VALUES ($1, $2, 'application', $3)`,
		f.engagement, f.org, f.app)
	f.exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`, f.vendor, f.app, f.org)
	if code := f.decide(f.sponsor, review, all[" vendor_target"].ID, "revoked", "user"); code != http.StatusOK {
		t.Fatalf("revoke the published target: %d", code)
	}
	if n := f.count(`vendor_org_targets WHERE id = $1`, f.publishedTarget); n != "0" {
		t.Errorf("the published target is still open")
	}
	if got := f.scalar(`SELECT string_agg(target_type, ',') FROM vendor_engagement_targets WHERE engagement_id = $1`, f.engagement); got != "device" {
		t.Errorf("the open engagement still names %s, want the device alone", got)
	}
	if n := f.count(`audit_events WHERE action = 'access_review.revoked' AND target_type = 'vendor_organization' AND target_id = $1`, f.vendorOrg); n != "1" {
		t.Errorf("closing the target is audited %s times on the vendor, want 1", n)
	}
	if f.held(f.vendor)["application"] || f.held(f.orphan)["application"] {
		t.Errorf("a vendor user still holds the closed target")
	}
	if !f.held(f.internal)["application"] {
		t.Errorf("closing a vendor target took an internal user's assignment")
	}

	// An administrator decides what has no sponsor.
	if code := f.decide(f.admin, review, all[f.orphan+" application"].ID, "revoked", "admin"); code != http.StatusOK {
		t.Errorf("admin decision: %d", code)
	}
}

func TestAVendorAccessDecisionIsTheCurrentSponsorsAndARevokeIsFinal(t *testing.T) {
	f, cleanup := newVendorFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	campaign, run := f.campaign(true)
	review := *run.ReviewID
	all := f.items(f.admin, review, "admin")
	item := func(kind string) string { return all[f.vendor+" "+kind].ID }
	batch := func(caller, decision string, roles ...string) int {
		code, _ := f.call(caller, http.MethodPost, "/reviews/"+review+"/items/batch-decision",
			`{"item_ids":["`+item("group")+`","`+item("role")+`"],"decision":"`+decision+`"}`, roles...)
		return code
	}

	// The identity is handed to another sponsor: they decide, and the old one
	// neither reads nor decides its items.
	f.exec(`UPDATE users SET sponsor_user_id = $1 WHERE id = $2`, f.stranger, f.vendor)
	if code := f.decide(f.sponsor, review, item("group"), "approved", "user"); code != http.StatusForbidden {
		t.Errorf("the former sponsor decides: %d, want 403", code)
	}
	if mine := f.items(f.sponsor, review, "user"); len(mine) != 1 {
		t.Errorf("the former sponsor reads %d items, want the vendor's target alone", len(mine))
	}
	if mine := f.items(f.stranger, review, "user"); len(mine) != len(vendorKinds) {
		t.Errorf("the new sponsor reads %d items, want %d", len(mine), len(vendorKinds))
	}

	if code := f.decide(f.stranger, review, item("group"), "kept", "user"); code != http.StatusConflict {
		t.Errorf("an unknown decision: %d, want 409", code)
	}
	if code := f.decide(f.stranger, review, item("group"), "revoked", "user"); code != http.StatusOK {
		t.Fatalf("the new sponsor revokes: %d", code)
	}
	// What a revoke removed is not relabelled as kept, by anyone, and a batch
	// that tries leaves its other items alone.
	if code := f.decide(f.stranger, review, item("group"), "approved", "user"); code != http.StatusConflict {
		t.Errorf("approving a revoked item: %d, want 409", code)
	}
	if code := batch(f.admin, "approved", "admin"); code != http.StatusConflict {
		t.Errorf("a batch over a revoked item: %d, want 409", code)
	}
	if got := f.scalar(`SELECT string_agg(decision, ',' ORDER BY resource_type) FROM review_items WHERE id = ANY($1)`,
		[]string{item("group"), item("role")}); got != "revoked,pending" {
		t.Errorf("decisions = %s, want revoked,pending", got)
	}

	// The campaign's type may change while a run is open; its deadline still
	// follows the review the run holds.
	f.exec(`UPDATE certification_campaigns SET type = 'user_access' WHERE id = $1`, campaign.ID)
	f.exec(`UPDATE campaign_runs SET deadline = NOW() - interval '1 minute' WHERE id = $1`, run.ID)
	f.s.checkVendorReviewDeadlines(orgctx.WithBypassRLS(context.Background()))
	if f.held(f.vendor)["pam_entry"] {
		t.Errorf("the deadline left an undecided grant")
	}
	if code := f.decide(f.stranger, review, item("role"), "approved", "user"); code != http.StatusConflict {
		t.Errorf("a decision on a closed review: %d, want 409", code)
	}

	// The other way round: a run over internal users' access is not swept as a
	// vendor's because its campaign became one.
	other := f.scalar(`INSERT INTO access_reviews (org_id, name, type, status, start_date, end_date)
		VALUES ($1, 'internal', 'user_access', 'in_progress', NOW(), NOW()) RETURNING id::text`, f.org)
	f.exec(`INSERT INTO review_items (org_id, review_id, user_id, resource_type, resource_id) VALUES ($1, $2, $3, 'application', $4)`,
		f.org, other, f.internal, f.app)
	f.exec(`UPDATE certification_campaigns SET type = 'vendor_access' WHERE id = $1`, campaign.ID)
	f.exec(`INSERT INTO campaign_runs (org_id, campaign_id, review_id, status, started_at, deadline)
		VALUES ($1, $2, $3, 'in_progress', NOW(), NOW() - interval '1 minute')`, f.org, campaign.ID, other)
	f.s.checkVendorReviewDeadlines(orgctx.WithBypassRLS(context.Background()))
	if !f.held(f.internal)["application"] {
		t.Errorf("the vendor sweep took an internal user's access")
	}
}

func TestAVendorAccessCampaignDefaultsAndItsDeadline(t *testing.T) {
	f, cleanup := newVendorFixture(t)
	if f == nil {
		return
	}
	defer cleanup()

	for name, body := range map[string]string{
		"manager strategy":          `{"name":"x","type":"vendor_access","reviewer_strategy":"manager"}`,
		"external reviewer":         `{"name":"x","type":"vendor_access","reviewer_strategy":"specific_user","reviewer_id":"` + f.vendor + `"}`,
		"unknown schedule":          `{"name":"x","type":"vendor_access","schedule":"weekly"}`,
		"sponsor on another review": `{"name":"x","type":"user_access","reviewer_strategy":"sponsor"}`,
	} {
		if code, out := f.call(f.admin, http.MethodPost, "/campaigns", body, "admin"); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, code, out)
		}
	}

	kept, keptRun := f.campaign(false)
	if kept.Schedule != "quarterly" || kept.ReviewerStrategy != "sponsor" || kept.DurationDays != 30 || kept.NextRunAt == nil {
		t.Errorf("campaign defaults = %+v", kept)
	}
	f.exec(`UPDATE campaign_runs SET deadline = NOW() - interval '1 minute' WHERE id = $1`, keptRun.ID)
	sweep := orgctx.WithBypassRLS(context.Background())
	f.s.checkVendorReviewDeadlines(sweep)
	for k, ok := range f.held(f.vendor) {
		if !ok {
			t.Errorf("without auto_revoke the deadline took %s", k)
		}
	}
	if got := f.scalar(`SELECT status FROM campaign_runs WHERE id = $1`, keptRun.ID); got != "expired" {
		t.Errorf("run status = %s, want expired", got)
	}
	if got := f.scalar(`SELECT status FROM access_reviews WHERE id = $1`, *keptRun.ReviewID); got != "expired" {
		t.Errorf("review status = %s, want expired", got)
	}
	if got := f.count(`review_items WHERE review_id = $1 AND (decision <> 'pending' OR comments IS DISTINCT FROM $2)`,
		*keptRun.ReviewID, notDecidedNote); got != "0" {
		t.Errorf("%s items are not recorded as not decided", got)
	}
	late := f.items(f.admin, *keptRun.ReviewID, "admin")[f.vendor+" group"]
	if code := f.decide(f.sponsor, *keptRun.ReviewID, late.ID, "approved", "user"); code != http.StatusConflict {
		t.Errorf("a decision after the deadline: %d, want 409", code)
	}

	// A canceled review takes nothing, auto_revoke or not.
	_, canceled := f.campaign(true)
	if err := f.s.UpdateReviewStatus(f.ctx, *canceled.ReviewID, ReviewStatusCanceled); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	f.exec(`UPDATE campaign_runs SET deadline = NOW() - interval '1 minute' WHERE id = $1`, canceled.ID)
	f.s.checkVendorReviewDeadlines(sweep)
	if !f.held(f.vendor)["pam_entry"] {
		t.Errorf("a canceled review revoked at its deadline")
	}

	_, run := f.campaign(true)
	items := f.items(f.admin, *run.ReviewID, "admin")
	if code := f.decide(f.sponsor, *run.ReviewID, items[f.vendor+" group"].ID, "approved", "user"); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	// The published target is kept too: revoking it would close the application
	// for every user of the vendor, whatever their own item says.
	if code := f.decide(f.sponsor, *run.ReviewID, items[" vendor_target"].ID, "approved", "user"); code != http.StatusOK {
		t.Fatalf("approve: %d", code)
	}
	f.s.checkVendorReviewDeadlines(sweep)
	if !f.held(f.vendor)["pam_entry"] {
		t.Errorf("revoked before the deadline")
	}
	f.exec(`UPDATE campaign_runs SET deadline = NOW() - interval '1 minute' WHERE id = $1`, run.ID)
	f.exec(`UPDATE certification_campaigns SET grace_period_days = 1 WHERE id = $1`, run.CampaignID)
	f.s.checkVendorReviewDeadlines(sweep)
	if !f.held(f.vendor)["pam_entry"] {
		t.Errorf("revoked inside the grace period")
	}
	f.exec(`UPDATE certification_campaigns SET grace_period_days = 0 WHERE id = $1`, run.CampaignID)
	f.s.checkVendorReviewDeadlines(sweep)
	held := f.held(f.vendor)
	for _, k := range vendorKinds {
		if held[k] != (k == "group") {
			t.Errorf("after the deadline %s held = %v", k, held[k])
		}
	}
	if got := f.scalar(`SELECT status || ' ' || auto_revoked_items || ' ' || reviewed_items FROM campaign_runs WHERE id = $1`, run.ID); got != fmt.Sprintf("expired %d %d", len(items)-2, len(items)) {
		t.Errorf("run record = %q", got)
	}
}
