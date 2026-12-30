package access

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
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

// The fleet page's revoke and Access 360's cut the same things: the device's
// sessions on the controller, its overlay identity, its tokens and its trust
// as a known device. Another device keeps all of them.
func TestTheFleetRevokeCutsWhatAccess360Cuts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s, db, mini, ctx := newDeviceRevokeService(t)
	if _, err := db.Pool.Exec(ctx, `ALTER TABLE enrolled_agents ADD COLUMN IF NOT EXISTS known_device_id UUID`); err != nil {
		t.Fatal(err)
	}

	// A controller that holds one edge session and one API session per
	// identity, and records what it is told to delete.
	var mu sync.Mutex
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/edge/management/v1/")
		if r.Method == http.MethodDelete {
			mu.Lock()
			deleted = append(deleted, path)
			mu.Unlock()
		}
		if r.Method == http.MethodGet && (path == "sessions" || path == "api-sessions") {
			var list []string
			for _, d := range []string{"fleet", "360", "other"} {
				list = append(list, `{"id":"`+path+`-`+d+`","identity":{"id":"zid-`+d+`"}}`)
			}
			_, _ = w.Write([]byte(`{"data":[` + strings.Join(list, ",") + `]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	zm := newTestZitiManager(t, srv.URL)
	zm.db = db
	s.SetZitiManager(zm)

	hour := time.Now().Add(time.Hour).Format(time.RFC3339)
	seeds := []string{`INSERT INTO users (id, org_id, username, email) VALUES ('` + devUser + `','` + devOrg + `','dana','dana@x.io')`}
	known := map[string]string{
		"fleet": "44444444-0000-0000-0000-0000000000f1",
		"360":   "44444444-0000-0000-0000-0000000000f2",
		"other": "44444444-0000-0000-0000-0000000000f3",
	}
	// The login session each device signed in on.
	logins := map[string]string{
		"fleet": "33333333-0000-0000-0000-0000000000f1",
		"360":   "33333333-0000-0000-0000-0000000000f2",
		"other": "33333333-0000-0000-0000-0000000000f3",
	}
	for d, id := range known {
		token := func(name, client, agent, used string) string {
			return `INSERT INTO oauth_refresh_tokens (token, client_id, user_id, org_id, session_id, family_id, agent_id, used_at, expires_at) VALUES
				('` + name + `','` + client + `','` + devUser + `','` + devOrg + `','` + logins[d] + `','` + id + `',` + agent + `,` + used + `,'` + hour + `')`
		}
		seeds = append(seeds,
			`INSERT INTO known_devices (id, user_id, org_id, fingerprint, trusted) VALUES ('`+id+`','`+devUser+`','`+devOrg+`','fp-`+d+`', true)`,
			`INSERT INTO enrolled_agents (org_id, agent_id, ziti_identity_id, status, enrolled_by_user_id, known_device_id) VALUES
				('`+devOrg+`','agent-`+d+`','zid-`+d+`','active','`+devUser+`','`+id+`')`,
			`INSERT INTO sessions (id, user_id, client_id, org_id, expires_at) VALUES ('`+logins[d]+`','`+devUser+`','openidx-mobile','`+devOrg+`','`+hour+`')`,
			// The device's token family, rotated once, and a token another
			// application got on the same sign-in, which names no device.
			token("rt-"+d+"-used", "openidx-mobile", "'agent-"+d+"'", "NOW()"),
			token("rt-"+d, "openidx-mobile", "'agent-"+d+"'", "NULL"),
			token("rt-"+d+"-app", "intranet", "NULL", "NULL"))
	}
	for _, seed := range seeds {
		if _, err := db.Pool.Exec(ctx, seed); err != nil {
			t.Fatalf("seed: %v\n%s", err, seed)
		}
	}

	h := NewAgentAPIHandler(zap.NewNop(), db, nil, nil)
	h.SetDeviceRevoker(s.executeDeviceRevoke)
	router := gin.New()
	router.DELETE("/agents/:agent_id", h.HandleRevokeAgent)
	router.POST("/users/:id/devices/:agentId/revoke", s.handleRevokeUserDevice)

	// state is what is left of one device: tokensLive counts the refresh
	// tokens of its sign-in that are still good, and signedOut says the login
	// session is revoked and marked for the refresh grant.
	state := func(d string) (st, zid string, trusted bool, tokensLive int, signedOut bool) {
		t.Helper()
		var revoked bool
		if err := db.Pool.QueryRow(ctx, `
			SELECT ea.status, COALESCE(ea.ziti_identity_id,''), kd.trusted,
			       (SELECT count(*) FROM oauth_refresh_tokens rt WHERE rt.session_id = $2::uuid AND rt.revoked_at IS NULL),
			       (SELECT COALESCE(revoked, false) FROM sessions WHERE id = $2::uuid)
			  FROM enrolled_agents ea JOIN known_devices kd ON kd.id = ea.known_device_id
			 WHERE ea.agent_id = $1`, "agent-"+d, logins[d]).Scan(&st, &zid, &trusted, &tokensLive, &revoked); err != nil {
			t.Fatalf("read %s: %v", d, err)
		}
		marked := mini.Exists("revoked_session:" + logins[d])
		if marked != revoked {
			t.Errorf("%s: session revoked %v, marker %v", d, revoked, marked)
		}
		return st, zid, trusted, tokensLive, revoked && marked
	}

	for d, req := range map[string]*http.Request{
		"fleet": httptest.NewRequest(http.MethodDelete, "/agents/agent-fleet", nil),
		"360":   httptest.NewRequest(http.MethodPost, "/users/"+devUser+"/devices/agent-360/revoke", nil),
	} {
		mu.Lock()
		deleted = nil
		mu.Unlock()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req.WithContext(ctx))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", d, w.Code, w.Body)
		}
		mu.Lock()
		got := slices.Clone(deleted)
		mu.Unlock()
		want := []string{"sessions/sessions-" + d, "api-sessions/api-sessions-" + d, "identities/zid-" + d}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the controller was told to delete %v, want %v", d, got, want)
		}
		if st, zid, trusted, live, out := state(d); st != "revoked" || zid != "" || trusted || live != 0 || !out {
			t.Errorf("%s: left %q, identity %q, trusted %v, %d tokens live, signed out %v", d, st, zid, trusted, live, out)
		}
	}
	if st, zid, trusted, live, out := state("other"); st != "active" || zid != "zid-other" || !trusted || live != 3 || out {
		t.Errorf("another device: %q, identity %q, trusted %v, %d tokens live, signed out %v", st, zid, trusted, live, out)
	}
}
