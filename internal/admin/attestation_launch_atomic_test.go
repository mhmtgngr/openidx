package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A launch that cannot create every item creates none: the campaign stays a
// draft and the caller is told, instead of a success over a partial review.
func TestAttestationLaunchIsAllOrNothing(t *testing.T) {
	s, campaignID, cleanup := launchFixture(t)
	if s == nil {
		return
	}
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	state := func() (v string) {
		t.Helper()
		if err := s.db.Pool.QueryRow(ctx, `SELECT status || ' ' ||
			(SELECT count(*) FROM attestation_items WHERE campaign_id = c.id)
			FROM attestation_campaigns c WHERE id = $1`, campaignID).Scan(&v); err != nil {
			t.Fatalf("read the campaign: %v", err)
		}
		return v
	}
	var second string
	if err := s.db.Pool.QueryRow(ctx, `INSERT INTO roles (name, org_id) VALUES ('refused-role', $1) RETURNING id::text`,
		launchOrg).Scan(&second); err != nil {
		t.Fatalf("seed role: %v", err)
	}
	exec(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, launchUser, second, launchOrg)
	// The database refuses one of the two items.
	exec(`ALTER TABLE attestation_items ADD CONSTRAINT refuse_one CHECK (resource_name <> 'refused-role')`)

	if w := launch(t, s, campaignID); w.Code != http.StatusInternalServerError {
		t.Errorf("launch with an item the database refuses: %d %s, want 500", w.Code, w.Body)
	}
	if got := state(); got != "draft 0" {
		t.Fatalf("the campaign = %q, want draft 0", got)
	}
	exec(`ALTER TABLE attestation_items DROP CONSTRAINT refuse_one`)
	if w := launch(t, s, campaignID); w.Code != http.StatusOK {
		t.Fatalf("launch: %d %s", w.Code, w.Body)
	}
	if got := state(); got != "active 2" {
		t.Errorf("the campaign = %q, want active 2", got)
	}
}

// A vault grant to a group has no user: it is reviewed like any other grant
// rather than failing the launch, and revoking it removes the grant.
func TestAttestationReviewsAVaultGrantWithNoUser(t *testing.T) {
	s, campaignID, cleanup := launchFixture(t)
	if s == nil {
		return
	}
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	scalar := func(q string, args ...any) (v string) {
		t.Helper()
		if err := s.db.Pool.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("query (%s): %v", q, err)
		}
		return v
	}
	secret := scalar(`INSERT INTO vault_secrets (org_id, name, type)
		VALUES ($1, 'att-secret', 'password') RETURNING id::text`, launchOrg)
	grant := scalar(`INSERT INTO vault_access_grants (org_id, secret_id, principal_type, principal_id, actions)
		VALUES ($1, $2, 'group', gen_random_uuid(), '{reveal}') RETURNING id::text`, launchOrg, secret)
	scalar(`UPDATE attestation_campaigns SET campaign_type = 'vault_access' WHERE id = $1 RETURNING id::text`, campaignID)

	if w := launch(t, s, campaignID); w.Code != http.StatusOK {
		t.Fatalf("launch: %d %s", w.Code, w.Body)
	}
	item := scalar(`SELECT id::text FROM attestation_items WHERE campaign_id = $1 AND resource_id = $2 AND user_id IS NULL`,
		campaignID, grant)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"decision":"revoked"}`)).
		WithContext(orgctx.With(context.Background(), orgctx.Org{ID: launchOrg}))
	c.Request.Header.Set("Content-Type", "application/json")
	c.Params = gin.Params{{Key: "id", Value: campaignID}, {Key: "itemId", Value: item}}
	c.Set("roles", []string{"admin"})
	s.handleDecideAttestationItem(c)
	if w.Code != http.StatusOK {
		t.Fatalf("decide: %d %s", w.Code, w.Body)
	}
	if n := scalar(`SELECT count(*)::text FROM vault_access_grants WHERE id = $1`, grant); n != "0" {
		t.Errorf("the revoked grant remains")
	}
}
