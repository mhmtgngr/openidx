package identity

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A vendor access review that removes a target from one member of an
// engagement holds against the engagement's sync: it grants the target again to
// nobody who was removed from it, and keeps granting it to everyone else.
func TestAnEngagementDoesNotGrantAgainWhatAReviewRemoved(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: org})
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	scalar := func(q string, args ...interface{}) string {
		t.Helper()
		var v string
		if err := db.Pool.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return v
	}
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	sponsor := scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		org, "ex-sponsor-"+suffix)
	vendor := scalar(`INSERT INTO vendor_organizations (org_id, name) VALUES ($1, $2) RETURNING id::text`, org, "ex-acme-"+suffix)
	external := func(name string) string {
		return scalar(`
			INSERT INTO users (org_id, username, email, user_type, vendor_org_id, sponsor_user_id, account_expires_at, account_status)
			VALUES ($1, $2::text, $2::text || '@supplier.example.test', 'external', $3, $4, NOW() + interval '30 days', 'active')
			RETURNING id::text`, org, name+"-"+suffix, vendor, sponsor)
	}
	removed, kept := external("ex-removed"), external("ex-kept")
	app := scalar(`INSERT INTO applications (org_id, name, client_id, type) VALUES ($1, $2, $2, 'web') RETURNING id::text`, org, "ex-app-"+suffix)
	entry := scalar(`INSERT INTO pam_entries (org_id, name, entry_type, hostname, port)
		VALUES ($1, $2, 'ssh', 'target.example.test', 22) RETURNING id::text`, org, "ex-db-"+suffix)
	eng := scalar(`INSERT INTO vendor_engagements (org_id, vendor_org_id, title, starts_at, ends_at)
		VALUES ($1, $2, 'work', NOW() - interval '1 minute', NOW() + interval '1 day') RETURNING id::text`, org, vendor)
	exec(`INSERT INTO vendor_engagement_targets (engagement_id, org_id, target_type, target_id)
		VALUES ($1, $2, 'application', $3), ($1, $2, 'pam_entry', $4)`, eng, org, app, entry)

	sync := func() {
		t.Helper()
		if _, err := syncEngagementGrants(ctx, db.Pool, org, eng); err != nil {
			t.Fatalf("sync: %v", err)
		}
	}
	held := func(user string) string {
		return scalar(`SELECT
			(SELECT count(*) FROM pam_entry_grants WHERE principal_id = $1 AND (expires_at IS NULL OR expires_at > NOW()))::text || '/' ||
			(SELECT count(*) FROM user_application_assignments WHERE user_id = $1::uuid AND (expires_at IS NULL OR expires_at > NOW()))::text`, user)
	}
	sync()
	if held(removed) != "1/1" || held(kept) != "1/1" {
		t.Fatalf("before: removed %s, kept %s", held(removed), held(kept))
	}

	for target, id := range map[string]string{"application": app, "pam_entry": entry} {
		exec(`INSERT INTO vendor_access_exclusions (engagement_id, org_id, user_id, target_type, target_id)
			VALUES ($1, $2, $3, $4, $5)`, eng, org, removed, target, id)
	}
	// The sync cuts what a removed member still holds, and writes it no more.
	sync()
	sync()
	if held(removed) != "0/0" {
		t.Errorf("the removed member holds %s after the sync, want 0/0", held(removed))
	}
	if held(kept) != "1/1" {
		t.Errorf("the other member holds %s, want 1/1", held(kept))
	}
}
