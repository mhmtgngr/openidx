package access

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// Quarantine holds a user's devices until an administrator lifts it: enrolling
// again does not, the account stays enabled, and nobody else's device is hit.
func TestKillSwitchQuarantineHoldsUntilReinstated(t *testing.T) {
	c, exec, query := newContinuityHarness(t, "quarantine-org")
	token := "quarantine-org-fleet"
	mine := c.enrolled(c.enrol(token, machine("PC-1", "win2:q-mine", "")))
	other := c.enrolled(c.enrol(token, machine("PC-2", "win2:q-other", "")))
	if err := exec(`UPDATE enrolled_agents SET enrolled_by_user_id = $2::uuid, ziti_identity_id = 'zid-q' WHERE agent_id = $1`, mine.AgentID, c.admin); err != nil {
		t.Fatal(err)
	}
	// A controller that records the role attributes each patch leaves and the
	// sessions it is told to delete; the device holds one session of each kind.
	var mu sync.Mutex
	attrs := map[string][]string{}
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			var b struct {
				RoleAttributes *[]string `json:"roleAttributes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&b)
			if b.RoleAttributes != nil {
				mu.Lock()
				attrs[r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]] = *b.RoleAttributes
				mu.Unlock()
			}
		}
		path := strings.TrimPrefix(r.URL.Path, "/edge/management/v1/")
		if r.Method == http.MethodDelete {
			mu.Lock()
			deleted = append(deleted, path)
			mu.Unlock()
		}
		if r.Method == http.MethodGet && (path == "sessions" || path == "api-sessions") {
			_, _ = w.Write([]byte(`{"data":[{"id":"` + path + `-q","identity":{"id":"zid-q"}},{"id":"` + path + `-x","identity":{"id":"zid-x"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	zm := newTestZitiManager(t, srv.URL)
	zm.db = c.h.db
	ctx := orgctx.With(c.ctx, orgctx.Org{ID: c.orgID})
	s := &Service{db: c.h.db, logger: c.h.logger}
	c.h.zm = zm

	// What the device carries before: its own markers, its user's groups and
	// assigned application, and the trust its own compliance gives it.
	zm.cfg.PostureDeviceTrustGate = "enforce"
	if err := exec(`UPDATE enrolled_agents SET compliance_status = 'compliant', last_report_at = NOW() WHERE agent_id = $1`, mine.AgentID); err != nil {
		t.Fatal(err)
	}
	var appID string
	query([]any{&appID}, `WITH r AS (INSERT INTO proxy_routes (org_id, name, from_url, to_url)
			VALUES ($1::uuid, 'q-vault', 'https://q-vault.example.test', 'http://upstream.example.test') RETURNING id),
		a AS (INSERT INTO applications (org_id, client_id, name, type, route_id)
			SELECT $1::uuid, 'q-vault', 'Vault', 'web', r.id FROM r RETURNING id),
		g AS (INSERT INTO user_application_assignments (user_id, application_id, org_id)
			SELECT $2::uuid, a.id, $1::uuid FROM a)
		SELECT id::text FROM a`, c.orgID, c.admin)
	dialable := []string{"q-ops", "enrolled-users", "app-" + appID, "device-trusted"}
	if err := exec(`WITH g AS (INSERT INTO groups (org_id, name) VALUES ($1::uuid, 'q-ops') RETURNING id)
		INSERT INTO group_memberships (user_id, group_id, org_id) SELECT $2::uuid, g.id, $1::uuid FROM g`, c.orgID, c.admin); err != nil {
		t.Fatal(err)
	}
	if err := zm.SyncDeviceIdentity(ctx, mine.AgentID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	before := attrs["zid-q"]
	delete(attrs, "zid-q")
	mu.Unlock()
	for _, want := range append([]string{"user-" + c.admin}, dialable...) {
		if !slices.Contains(before, want) {
			t.Fatalf("before the quarantine the device carries %v, want %q", before, want)
		}
	}
	status := func(id string) (st string, held bool) {
		query([]any{&st, &held}, `SELECT status, quarantined_at IS NOT NULL FROM enrolled_agents WHERE agent_id = $1`, id)
		return
	}
	reinstate := func(id string) int {
		return c.send(http.MethodPost, "/api/v1/access/agents/"+id+"/reinstate", nil, nil).Code
	}

	// The controller is away when the switch is pressed.
	var res KillSwitchResult
	if n := s.quarantineUserDevices(ctx, c.orgID, c.admin, &res); n != 1 || len(res.Warnings) == 0 {
		t.Fatalf("quarantined %d devices with warnings %v, want 1 and a warning", n, res.Warnings)
	}
	if st, held := status(mine.AgentID); st != "suspended" || !held {
		t.Fatalf("the device is %q, held %v", st, held)
	}
	if st, held := status(other.AgentID); st != "active" || held {
		t.Errorf("another device was touched: %q, held %v", st, held)
	}
	var enabled bool
	if query([]any{&enabled}, `SELECT enabled FROM users WHERE id = $1::uuid`, c.admin); !enabled {
		t.Error("the account was disabled")
	}
	// The poller takes its attributes once the controller is back, once.
	zm.syncStaleDeviceIdentities(ctx)
	mu.Lock()
	got, patched := attrs["zid-q"]
	delete(attrs, "zid-q")
	mu.Unlock()
	if !patched {
		t.Fatal("the poller did not sync the quarantined device")
	}
	for _, a := range dialable {
		if slices.Contains(got, a) {
			t.Errorf("a quarantined device keeps %q", a)
		}
	}
	zm.syncStaleDeviceIdentities(ctx)
	mu.Lock()
	_, again := attrs["zid-q"]
	mu.Unlock()
	if again {
		t.Error("the poller patches a quarantined device every cycle")
	}

	w := c.enrol(token, machine("PC-1", "win2:q-mine", ""))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "agent_quarantined") {
		t.Fatalf("enrolling a quarantined device: %d %s", w.Code, w.Body.String())
	}
	if st, held := status(mine.AgentID); st != "suspended" || !held {
		t.Errorf("the refused enrolment lifted it: %q, held %v", st, held)
	}
	if code := reinstate(other.AgentID); code == http.StatusOK {
		t.Error("an active device could be reinstated")
	}
	if code := reinstate(mine.AgentID); code != http.StatusOK {
		t.Fatalf("reinstate: %d", code)
	}
	if st, held := status(mine.AgentID); st != "active" || held {
		t.Errorf("after reinstating: %q, held %v", st, held)
	}
	mu.Lock()
	restored := attrs["zid-q"]
	mu.Unlock()
	if !slices.Equal(restored, before) {
		t.Errorf("reinstating patched %v back, want %v", restored, before)
	}
	if code := c.config(mine); code != http.StatusOK {
		t.Errorf("the device's own credential answers %d after the quarantine, want 200", code)
	}

	// The switch pressed with the controller connected takes the attributes
	// and cuts the device's sessions at once, and no other identity's.
	s.SetZitiManager(zm)
	mu.Lock()
	deleted = nil
	delete(attrs, "zid-q")
	mu.Unlock()
	var connected KillSwitchResult
	if n := s.quarantineUserDevices(ctx, c.orgID, c.admin, &connected); n != 1 || len(connected.Warnings) != 0 {
		t.Fatalf("quarantined %d devices with warnings %v, want 1 and none", n, connected.Warnings)
	}
	mu.Lock()
	got, patched = attrs["zid-q"]
	cut := slices.Clone(deleted)
	mu.Unlock()
	if !patched {
		t.Fatal("the quarantine did not patch the device identity")
	}
	for _, a := range dialable {
		if slices.Contains(got, a) {
			t.Errorf("a quarantined device keeps %q", a)
		}
	}
	if want := []string{"sessions/sessions-q", "api-sessions/api-sessions-q"}; !slices.Equal(cut, want) {
		t.Errorf("the controller was told to delete %v, want %v", cut, want)
	}
	if code := reinstate(mine.AgentID); code != http.StatusOK {
		t.Fatalf("reinstate: %d", code)
	}
	mu.Lock()
	restored = attrs["zid-q"]
	mu.Unlock()
	if !slices.Equal(restored, before) {
		t.Errorf("reinstating patched %v back, want %v", restored, before)
	}

	// A plain suspension still lifts by enrolling again.
	if err := exec(`UPDATE enrolled_agents SET status = 'suspended' WHERE agent_id = $1`, other.AgentID); err != nil {
		t.Fatal(err)
	}
	c.enrolled(c.enrol(token, machine("PC-2", "win2:q-other", "")))
	if st, _ := status(other.AgentID); st != "active" {
		t.Errorf("a suspended device re-enrolled to %q", st)
	}
}
