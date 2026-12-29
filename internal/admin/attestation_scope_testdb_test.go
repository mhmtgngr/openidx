package admin

import (
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
)

// Nothing narrows a campaign by its scope, so one that asks for it is refused
// rather than reviewing everything. A campaign stored with a scope is still
// read, and launches once the scope is cleared.
func TestAttestationScopeIsRefused(t *testing.T) {
	f, cleanup := newAttFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	narrow := map[string]any{"roles": []string{"x"}}
	create := func(scope any) int {
		body := map[string]any{"name": "scoped", "campaign_type": "role_certification"}
		if scope != nil {
			body["scope"] = scope
		}
		return f.call(f.orgA, http.MethodPost, "/", nil, body, f.svc.handleCreateAttestationCampaign).Code
	}
	id := gin.Params{{Key: "id", Value: f.campaignA}}
	update := func(scope any) int {
		return f.call(f.orgA, http.MethodPut, "/", id, map[string]any{"scope": scope}, f.svc.handleUpdateAttestationCampaign).Code
	}

	if code := create(narrow); code != http.StatusBadRequest {
		t.Errorf("create with a scope: %d, want 400", code)
	}
	for name, scope := range map[string]any{"none": nil, "empty": map[string]any{}} {
		if code := create(scope); code != http.StatusCreated {
			t.Errorf("create with scope %s: %d, want 201", name, code)
		}
	}
	if code := update(narrow); code != http.StatusBadRequest {
		t.Errorf("update to a scope: %d, want 400", code)
	}

	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE attestation_campaigns SET scope = '{"roles":["x"]}' WHERE id = $1`, f.campaignA); err != nil {
		t.Fatal(err)
	}
	if w := f.call(f.orgA, http.MethodGet, "/", id, nil, f.svc.handleGetAttestationCampaign); w.Code != http.StatusOK {
		t.Errorf("reading a stored scope: %d, want 200", w.Code)
	}
	launchIt := func() int {
		return f.call(f.orgA, http.MethodPost, "/", id, nil, f.svc.handleLaunchAttestationCampaign).Code
	}
	if code := launchIt(); code != http.StatusBadRequest {
		t.Errorf("launch with a stored scope: %d, want 400", code)
	}
	if code := update(map[string]any{}); code != http.StatusOK {
		t.Errorf("clearing the scope: %d, want 200", code)
	}
	if code := launchIt(); code != http.StatusOK {
		t.Errorf("launch once cleared: %d, want 200", code)
	}
}
