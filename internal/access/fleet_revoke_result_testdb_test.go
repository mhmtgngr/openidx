package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

// The fleet page's revoke is the full one, and it says what it could not do.
func TestTheFleetRevokeCutsTheDeviceAndReportsWhatItCouldNot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s, db, _, ctx := newDeviceRevokeService(t)
	// Columns the fleet route reads beyond the harness's own.
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE enrolled_agents ADD COLUMN IF NOT EXISTS known_device_id UUID`); err != nil {
		t.Fatal(err)
	}
	hour := time.Now().Add(time.Hour).Format(time.RFC3339)
	for _, seed := range []string{
		`INSERT INTO users (id, org_id, username, email) VALUES ('` + devUser + `','` + devOrg + `','dana','dana@x.io')`,
		`INSERT INTO enrolled_agents (org_id, agent_id, ziti_identity_id, status, enrolled_by_user_id) VALUES
			('` + devOrg + `','agent-plain',NULL,'active','` + devUser + `'),
			('` + devOrg + `','agent-overlay','zid-o','active','` + devUser + `')`,
		`INSERT INTO oauth_refresh_tokens (token, client_id, user_id, org_id, agent_id, expires_at) VALUES
			('rt-plain','openidx-mobile','` + devUser + `','` + devOrg + `','agent-plain','` + hour + `')`,
	} {
		if _, err := db.Pool.Exec(ctx, seed); err != nil {
			t.Fatalf("seed: %v\n%s", err, seed)
		}
	}
	h := NewAgentAPIHandler(zap.NewNop(), db, nil, nil)
	h.SetDeviceRevoker(s.executeDeviceRevoke)
	router := gin.New()
	router.DELETE("/agents/:agent_id", h.HandleRevokeAgent)
	revoke := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/agents/"+id, nil).WithContext(ctx))
		return w
	}

	w := revoke("agent-plain")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "warnings") {
		t.Errorf("a full revoke: %d %s, want 200 without warnings", w.Code, w.Body.String())
	}
	var live int
	if err := db.Pool.QueryRow(ctx, `SELECT count(*) FROM oauth_refresh_tokens WHERE agent_id = 'agent-plain' AND revoked_at IS NULL`).Scan(&live); err != nil || live != 0 {
		t.Errorf("%d refresh tokens of the device are still good (%v)", live, err)
	}

	// No controller is connected, so the overlay identity stands. The answer
	// says so and the row keeps the identity for the next try.
	w = revoke("agent-overlay")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "controller not connected") {
		t.Errorf("an incomplete revoke: %d %s, want 200 naming what was not done", w.Code, w.Body.String())
	}
	var status, zid string
	if err := db.Pool.QueryRow(ctx, `SELECT status, COALESCE(ziti_identity_id,'') FROM enrolled_agents WHERE agent_id = 'agent-overlay'`).Scan(&status, &zid); err != nil {
		t.Fatal(err)
	}
	if status != "revoked" || zid != "zid-o" {
		t.Errorf("status %q, identity %q; want revoked with the identity kept", status, zid)
	}
}
