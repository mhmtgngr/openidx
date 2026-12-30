package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A setting the due-date sweep could not act on is refused, and a campaign the
// due date closed takes no further decision.
func TestAttestationDueDateSettings(t *testing.T) {
	f, cleanup := newAttFixture(t)
	if f == nil {
		return
	}
	defer cleanup()
	call := func(handler gin.HandlerFunc, campaign, item, body string) (int, string) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)).
			WithContext(orgctx.With(f.ctx, orgctx.Org{ID: f.orgA}))
		c.Request.Header.Set("Content-Type", "application/json")
		c.Params = gin.Params{{Key: "id", Value: campaign}, {Key: "itemId", Value: item}}
		c.Set("roles", []string{"admin"})
		c.Set("user_id", f.userA2)
		handler(c)
		return w.Code, w.Body.String()
	}
	future := time.Now().Add(72 * time.Hour).Format(time.RFC3339)
	past := time.Now().Add(-time.Hour).Format(time.RFC3339)
	body := func(settings string) string {
		return `{"name":"due","campaign_type":"role_certification"` + settings + `}`
	}
	for name, settings := range map[string]string{
		"auto-revoke with no due date": `,"auto_revoke_on_expiry":true`,
		"a reminder day of zero":       `,"reminder_days":[0]`,
		"reminder days that are text":  `,"reminder_days":"7,3"`,
		"an escalation of ten years+":  `,"escalation_after_days":40000`,
	} {
		if code, out := call(f.svc.handleCreateAttestationCampaign, "", "", body(settings)); code != http.StatusBadRequest {
			t.Errorf("create with %s: %d %s, want 400", name, code, out)
		}
	}
	create := func(settings string) string {
		t.Helper()
		code, out := call(f.svc.handleCreateAttestationCampaign, "", "", body(settings))
		var made struct{ ID string }
		if code != http.StatusCreated || json.Unmarshal([]byte(out), &made) != nil {
			t.Fatalf("create %s: %d %s", settings, code, out)
		}
		return made.ID
	}

	plain := create("")
	for name, settings := range map[string]string{
		"auto-revoke with no due date": `{"auto_revoke_on_expiry":true}`,
		"a reminder day of zero":       `{"reminder_days":[0]}`,
		"an escalation of zero":        `{"escalation_after_days":0}`,
	} {
		if code, out := call(f.svc.handleUpdateAttestationCampaign, plain, "", settings); code != http.StatusBadRequest {
			t.Errorf("update with %s: %d %s, want 400", name, code, out)
		}
	}
	if code, out := call(f.svc.handleUpdateAttestationCampaign, plain, "",
		`{"auto_revoke_on_expiry":true,"reminder_days":[5],"due_date":"`+future+`"}`); code != http.StatusOK {
		t.Errorf("update with a due date: %d %s", code, out)
	}
	if code, out := call(f.svc.handleLaunchAttestationCampaign, plain, "", ""); code != http.StatusOK {
		t.Errorf("launch with a due date ahead: %d %s", code, out)
	}
	late := create(`,"due_date":"` + past + `"`)
	if code, out := call(f.svc.handleLaunchAttestationCampaign, late, "", ""); code != http.StatusBadRequest {
		t.Errorf("launch past the due date: %d %s, want 400", code, out)
	}

	// The due date closed it.
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE attestation_campaigns SET status = 'expired' WHERE id = $1`, f.campaignA); err != nil {
		t.Fatalf("expire: %v", err)
	}
	if code, out := call(f.svc.handleDecideAttestationItem, f.campaignA, f.itemA, `{"decision":"certified"}`); code != http.StatusConflict {
		t.Errorf("deciding in a closed campaign: %d %s, want 409", code, out)
	}
	if code, out := call(f.svc.handleDelegateAttestationItem, f.campaignA, f.itemA, `{"delegate_to":"`+f.userA2+`"}`); code != http.StatusNotFound {
		t.Errorf("delegating in a closed campaign: %d %s, want 404", code, out)
	}
	if decision, _ := f.itemState(f.itemA); decision != "pending" {
		t.Errorf("the item in the closed campaign = %q, want pending", decision)
	}
	if code, out := call(f.svc.handleDecideAttestationItem, f.campaignA, "00000000-0000-0000-0000-0000000000ff", `{"decision":"certified"}`); code != http.StatusNotFound {
		t.Errorf("deciding an item that is not there: %d %s, want 404", code, out)
	}
}
