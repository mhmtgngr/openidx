package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// "Specific User" and "Resource Owner" assign each item to the person they
// name, a campaign that could not is refused, and what has no such person goes
// to a holder of the administrator role rather than to whoever is called admin.
func TestAttestationReviewerStrategies(t *testing.T) {
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)

	const org = "00000000-0000-0000-0000-000000000010"
	bypass := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(bypass, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	scalar := func(q string, args ...any) (v string) {
		t.Helper()
		if err := db.Pool.QueryRow(bypass, q, args...).Scan(&v); err != nil {
			t.Fatalf("query (%s): %v", q, err)
		}
		return v
	}
	user := func(orgID, name string) string {
		return scalar(`INSERT INTO users (org_id, username, email, enabled)
			VALUES ($1, $2::text, $2::text || '@example.test', true) RETURNING id::text`, orgID, name)
	}
	other := scalar(`INSERT INTO organizations (name, slug) VALUES ('att-other', 'att-other') RETURNING id::text`)
	foreign := user(other, "att-foreign")
	boss, owner, picked, subject := user(org, "att-boss"), user(org, "att-owner"), user(org, "att-picked"), user(org, "att-subject")
	disabled := user(org, "att-disabled")
	exec(`UPDATE users SET enabled = false WHERE id = $1`, disabled)
	// The account called admin holds the role no longer; att-boss does.
	exec(`DELETE FROM user_roles WHERE org_id = $1`, org)
	exec(`INSERT INTO user_roles (user_id, role_id, org_id) SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = 'admin'`, boss, org)
	role := scalar(`INSERT INTO roles (org_id, name) VALUES ($1, 'att-role') RETURNING id::text`, org)
	unowned := scalar(`INSERT INTO roles (org_id, name) VALUES ($1, 'att-unowned') RETURNING id::text`, org)
	for _, u := range []string{subject, owner} {
		exec(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, u, role, org)
	}
	exec(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, subject, unowned, org)
	exec(`INSERT INTO entitlement_metadata (org_id, entitlement_type, entitlement_id, owner_id) VALUES ($1, 'role', $2, $3)`, org, role, owner)

	s := &Service{db: db, logger: zap.NewNop()}
	call := func(handler gin.HandlerFunc, id, body string) (int, map[string]any) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: org}))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Params = gin.Params{{Key: "id", Value: id}}
		c.Set("roles", []string{"admin"})
		c.Set("user_id", boss)
		handler(c)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	body := func(kind, strategy, reviewer string) string {
		b, _ := json.Marshal(map[string]any{"name": "att " + strategy, "campaign_type": kind,
			"reviewer_strategy": strategy, "reviewer_id": reviewer})
		return string(b)
	}

	for name, b := range map[string]string{
		"nobody picked":           body("role_certification", "specific_user", ""),
		"not an id":               body("role_certification", "specific_user", "someone"),
		"a disabled user":         body("role_certification", "specific_user", disabled),
		"another organization's":  body("role_certification", "specific_user", foreign),
		"owner of a vault grant":  body("vault_access", "owner", ""),
		"owner of a rotation":     body("rotation_policy", "owner", ""),
		"a strategy nobody knows": body("role_certification", "admin", ""),
	} {
		if code, out := call(s.handleCreateAttestationCampaign, "", b); code != http.StatusBadRequest {
			t.Errorf("create with %s: %d %v, want 400", name, code, out)
		}
	}

	create := func(strategy, reviewer string) string {
		t.Helper()
		code, out := call(s.handleCreateAttestationCampaign, "", body("role_certification", strategy, reviewer))
		if code != http.StatusCreated {
			t.Fatalf("create %s: %d %v", strategy, code, out)
		}
		return out["id"].(string)
	}
	reviewerOf := func(campaign, subjectID, roleID string) string {
		return scalar(`SELECT COALESCE(reviewer_id::text, '') FROM attestation_items
			WHERE campaign_id = $1 AND user_id = $2 AND resource_id = $3`, campaign, subjectID, roleID)
	}
	launchIt := func(campaign string) {
		t.Helper()
		if code, out := call(s.handleLaunchAttestationCampaign, campaign, ""); code != http.StatusOK {
			t.Fatalf("launch: %d %v", code, out)
		}
	}

	named := create("specific_user", picked)
	if code, out := call(s.handleUpdateAttestationCampaign, named, `{"reviewer_id":"`+disabled+`"}`); code != http.StatusBadRequest {
		t.Errorf("update to a disabled reviewer: %d %v, want 400", code, out)
	}
	launchIt(named)
	for _, got := range []string{reviewerOf(named, subject, role), reviewerOf(named, subject, unowned), reviewerOf(named, boss, scalar(
		`SELECT id::text FROM roles WHERE org_id = $1 AND name = 'admin'`, org))} {
		if got != picked {
			t.Errorf("specific_user: reviewer %q, want the picked user", got)
		}
	}

	owned := create("owner", "")
	launchIt(owned)
	if got := reviewerOf(owned, subject, role); got != owner {
		t.Errorf("owner: reviewer %q, want the role's owner", got)
	}
	// Nobody reviews their own access, and an unowned role has no owner.
	for name, got := range map[string]string{"own access": reviewerOf(owned, owner, role), "no owner": reviewerOf(owned, subject, unowned)} {
		if got != boss {
			t.Errorf("owner, %s: reviewer %q, want the holder of the admin role", name, got)
		}
	}

	// A picked reviewer who can no longer review stops the launch.
	stale := create("specific_user", picked)
	exec(`UPDATE users SET enabled = false WHERE id = $1`, picked)
	if code, out := call(s.handleLaunchAttestationCampaign, stale, ""); code != http.StatusBadRequest {
		t.Errorf("launch with a reviewer since disabled: %d %v, want 400", code, out)
	}
	if got := scalar(`SELECT status || ' ' || (SELECT count(*) FROM attestation_items WHERE campaign_id = c.id)
		FROM attestation_campaigns c WHERE id = $1`, stale); got != "draft 0" {
		t.Errorf("the refused campaign = %q, want draft 0", got)
	}
}

// The reviewer an item names is told, and reads and decides it through the
// routes without being an administrator. Nobody else does, and running the
// campaign stays with administrators.
func TestAnAttestationReviewerDecidesTheirOwnItems(t *testing.T) {
	db, cleanup := setupPAMTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)

	const org = "00000000-0000-0000-0000-000000000010"
	bypass := orgctx.WithBypassRLS(context.Background())
	scalar := func(q string, args ...any) (v string) {
		t.Helper()
		if err := db.Pool.QueryRow(bypass, q, args...).Scan(&v); err != nil {
			t.Fatalf("query (%s): %v", q, err)
		}
		return v
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Pool.Exec(bypass, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	user := func(name string) string {
		return scalar(`INSERT INTO users (org_id, username, email, enabled)
			VALUES ($1, $2::text, $2::text || '@example.test', true) RETURNING id::text`, org, name)
	}
	manager, away, other := user("rev-manager"), user("rev-away"), user("rev-other")
	mine, theirs, own := user("rev-mine"), user("rev-theirs"), user("rev-own")
	exec(`UPDATE users SET manager_id = $1 WHERE id = $2`, manager, mine)
	exec(`UPDATE users SET manager_id = $1 WHERE id = $2`, away, theirs)
	exec(`UPDATE users SET manager_id = id WHERE id = $1`, own)
	exec(`UPDATE users SET enabled = false WHERE id = $1`, away)
	exec(`DELETE FROM user_roles WHERE org_id = $1`, org)
	admin := user("rev-admin")
	exec(`INSERT INTO user_roles (user_id, role_id, org_id) SELECT $1, id, org_id FROM roles WHERE org_id = $2 AND name = 'admin'`, admin, org)
	role := scalar(`INSERT INTO roles (org_id, name) VALUES ($1, 'manager')
		ON CONFLICT (org_id, name) DO UPDATE SET name = excluded.name RETURNING id::text`, org)
	for _, u := range []string{mine, theirs, own} {
		exec(`INSERT INTO user_roles (user_id, role_id, org_id) VALUES ($1, $2, $3)`, u, role, org)
	}

	s := &Service{db: db, logger: zap.NewNop(), config: &config.Config{}}
	call := func(caller, method, path, body string, roles ...string) (int, map[string]any) {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: org}))
			c.Set("user_id", caller)
			c.Set("roles", roles)
		})
		RegisterRoutes(r.Group(""), s)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, "/attestation-campaigns"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		r.ServeHTTP(w, req)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	listed := func(caller, path string, roles ...string) int {
		t.Helper()
		code, out := call(caller, "GET", path, "", roles...)
		if code != http.StatusOK {
			t.Fatalf("GET %q: %d %v", path, code, out)
		}
		return len(out["data"].([]any))
	}

	code, out := call(admin, "POST", "", `{"name":"rev","campaign_type":"entitlement_review"}`, "admin")
	if code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	campaign := "/" + out["id"].(string)
	for _, route := range []string{"", campaign + "/launch"} {
		if code, _ := call(manager, "POST", route, `{"name":"x","campaign_type":"role_certification"}`, "user"); code != http.StatusForbidden {
			t.Errorf("POST %q by a user: %d, want 403", route, code)
		}
	}
	if code, out := call(admin, "POST", campaign+"/launch", "", "admin"); code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, out)
	}
	item := func(subject, want string) string {
		t.Helper()
		if got := scalar(`SELECT reviewer_id::text FROM attestation_items WHERE campaign_id = $1 AND user_id = $2 AND resource_id = $3`,
			campaign[1:], subject, role); got != want {
			t.Errorf("reviewer of the item = %s, want %s", got, want)
		}
		return scalar(`SELECT id::text FROM attestation_items WHERE campaign_id = $1 AND user_id = $2 AND resource_id = $3`, campaign[1:], subject, role)
	}
	mineItem := item(mine, manager)
	// A disabled manager, or one's own, cannot review.
	theirsItem := item(theirs, admin)
	item(own, admin)

	if got := scalar(`SELECT count(*)::text FROM notifications WHERE user_id = $1 AND title = 'An attestation waits for you' AND body LIKE '%1 item(s)%'`, manager); got == "0" {
		t.Error("the reviewer was not told")
	}
	if got := listed(manager, "", "user"); got != 1 {
		t.Errorf("the reviewer lists %d campaigns, want 1", got)
	}
	if got := listed(manager, campaign+"/items", "user"); got != 1 {
		t.Errorf("the reviewer lists %d items, want their own 1", got)
	}
	if got := listed(admin, campaign+"/items", "admin"); got != 4 {
		t.Errorf("an administrator lists %d items, want 4", got)
	}
	if _, out := call(manager, "GET", campaign+"/progress", "", "user"); out["total"] != float64(1) {
		t.Errorf("the reviewer's progress = %v, want a total of 1", out)
	}
	if a, b := listed(other, "", "user"), listed(other, campaign+"/items", "user"); a != 0 || b != 0 {
		t.Errorf("a user who reviews nothing lists %d campaigns and %d items", a, b)
	}

	decide := func(caller, id string, roles ...string) int {
		code, _ := call(caller, "POST", campaign+"/items/"+id+"/decide", `{"decision":"revoked"}`, roles...)
		return code
	}
	if code := decide(other, mineItem, "user"); code != http.StatusNotFound {
		t.Errorf("a decision by somebody else: %d, want 404", code)
	}
	if code := decide("", mineItem, "user"); code != http.StatusUnauthorized {
		t.Errorf("a decision by nobody: %d, want 401", code)
	}
	if code := decide(manager, theirsItem, "user"); code != http.StatusNotFound {
		t.Errorf("a decision on another reviewer's item: %d, want 404", code)
	}
	holds := func(u string) string {
		return scalar(`SELECT count(*)::text FROM user_roles WHERE user_id = $1 AND role_id = $2`, u, role)
	}
	if holds(mine) != "1" || holds(theirs) != "1" {
		t.Fatal("a refused decision took access away")
	}
	if code := decide(manager, mineItem, "user"); code != http.StatusOK {
		t.Errorf("a decision by the item's reviewer: %d, want 200", code)
	}
	if got := holds(mine) + holds(theirs); got != "01" {
		t.Errorf("roles held after the revocation = %s, want 01", got)
	}

	// The item says who decided it and when; an undecided one says neither.
	_, out = call(admin, "GET", campaign+"/items", "", "admin")
	for _, raw := range out["data"].([]any) {
		it := raw.(map[string]any)
		switch {
		case it["id"] == mineItem:
			if it["decided_by"] != manager || it["decided_by_name"] != "rev-manager" || it["decided_at"] == nil {
				t.Errorf("the decided item = by %v (%v) at %v, want the reviewer and a time", it["decided_by"], it["decided_by_name"], it["decided_at"])
			}
		case it["decided_by"] != nil || it["decided_at"] != nil:
			t.Errorf("an undecided item = by %v at %v, want neither", it["decided_by"], it["decided_at"])
		}
	}

	// A delegate decides instead; an external user is refused.
	vendor := scalar(`INSERT INTO vendor_organizations (org_id, name) VALUES ($1, 'rev-vendor') RETURNING id::text`, org)
	external := scalar(`INSERT INTO users (org_id, username, email, enabled, user_type, vendor_org_id, account_expires_at, sponsor_user_id)
		VALUES ($1, 'rev-external', 'rev-external@example.test', true, 'external', $2, NOW() + interval '1 day', $3) RETURNING id::text`,
		org, vendor, other)
	delegate := func(to string) int {
		code, _ := call(admin, "POST", campaign+"/items/"+theirsItem+"/delegate", `{"delegate_to":"`+to+`"}`, "admin")
		return code
	}
	if code := delegate(external); code != http.StatusBadRequest {
		t.Errorf("delegating to an external user: %d, want 400", code)
	}
	if code := delegate(other); code != http.StatusOK {
		t.Fatalf("delegating to a member: %d", code)
	}
	if code := decide(other, theirsItem, "user"); code != http.StatusOK {
		t.Errorf("a decision by the delegate: %d, want 200", code)
	}
}
