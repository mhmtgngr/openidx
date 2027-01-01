package access

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
)

const reinstatePath = "/api/v1/access/agents/"

// enrolKeyed enrols a machine that names a device key, signed by signer (the
// key's holder, or someone else, or nobody).
func (c *continuityHarness) enrolKeyed(token, fp, pub string, signer *ecdsa.PrivateKey) *httptest.ResponseRecorder {
	c.t.Helper()
	body := machine("PC-KEY", fp, "")
	body["device_key"] = map[string]string{"public_key": pub, "kind": "software"}
	raw, err := json.Marshal(body)
	if err != nil {
		c.t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/access/agent/enroll", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if signer != nil {
		ts, sig := signAgentRequest(c.t, signer, http.MethodPost, "/api/v1/access/agent/enroll", "", time.Now(), raw)
		req.Header.Set(headerAgentKeyTimestamp, ts)
		req.Header.Set(headerAgentKeySignature, sig)
	}
	w := httptest.NewRecorder()
	c.router.ServeHTTP(w, req)
	return w
}

// A reinstated device is a newly enrolled, untrusted one: nothing of its old
// standing comes back, it takes its row only with the key it had, and nobody
// can approve it into service instead.
func TestReinstateReturnsAnUntrustedDeviceThatMustProveItsKey(t *testing.T) {
	c, exec, query := newContinuityHarness(t, "reinstate-key-org")
	token := "reinstate-key-org-fleet"
	key, pub := newTestDeviceKey(t)
	otherKey, otherPub := newTestDeviceKey(t)
	first := c.enrolled(c.enrolKeyed(token, "win2:keyed", pub, key))

	var known string
	query([]any{&known}, `INSERT INTO known_devices (id, user_id, fingerprint, name, trusted, org_id)
		VALUES (gen_random_uuid(), $1, 'agent:keyed', 'PC-KEY', true, $2) RETURNING id::text`, c.admin, c.orgID)
	if w := c.send(http.MethodDelete, reinstatePath+first.AgentID, nil, nil); w.Code != http.StatusOK {
		t.Fatalf("revoke answered %d: %s", w.Code, w.Body.String())
	}
	// Left over from before the revoke: an identity the controller could not
	// delete, a passing report and device trust.
	if err := exec(`UPDATE enrolled_agents SET ziti_identity_id = 'zid-old', known_device_id = $2,
		compliance_status = 'compliant', compliance_score = 1, last_report_at = NOW() WHERE agent_id = $1`,
		first.AgentID, known); err != nil {
		t.Fatal(err)
	}
	if err := exec(`UPDATE known_devices SET trusted = true WHERE id = $1`, known); err != nil {
		t.Fatal(err)
	}

	w := c.send(http.MethodPost, reinstatePath+first.AgentID+"/reinstate", nil, nil)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), codeReinstateIdentityKept) {
		t.Fatalf("reinstate with the old identity still there answered %d: %s", w.Code, w.Body.String())
	}
	var status string
	query([]any{&status}, `SELECT status FROM enrolled_agents WHERE agent_id = $1`, first.AgentID)
	if status != agentStatusRevoked {
		t.Fatalf("a refused reinstate left status %q", status)
	}
	if err := exec(`UPDATE enrolled_agents SET ziti_identity_id = NULL WHERE agent_id = $1`, first.AgentID); err != nil {
		t.Fatal(err)
	}

	w = c.send(http.MethodPost, reinstatePath+first.AgentID+"/reinstate", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"device_key_required":true`) {
		t.Fatalf("reinstate answered %d: %s", w.Code, w.Body.String())
	}
	var compliance string
	var reported, trusted bool
	query([]any{&status, &compliance, &reported, &trusted}, `
		SELECT ea.status, ea.compliance_status, ea.last_report_at IS NOT NULL, kd.trusted
		  FROM enrolled_agents ea JOIN known_devices kd ON kd.id = ea.known_device_id
		 WHERE ea.agent_id = $1`, first.AgentID)
	if status != "pending" || compliance != "unknown" || reported || trusted {
		t.Errorf("after reinstate: status=%q compliance=%q reported=%v trusted=%v", status, compliance, reported, trusted)
	}
	if w := c.send(http.MethodPost, reinstatePath+first.AgentID+"/approve", nil, nil); w.Code != http.StatusConflict {
		t.Errorf("approving a reinstated device answered %d, want 409", w.Code)
	}

	for name, w := range map[string]*httptest.ResponseRecorder{
		"no key":         c.enrol(token, machine("PC-KEY", "win2:keyed", "")),
		"another key":    c.enrolKeyed(token, "win2:keyed", otherPub, otherKey),
		"not signed":     c.enrolKeyed(token, "win2:keyed", pub, nil),
		"signed wrongly": c.enrolKeyed(token, "win2:keyed", pub, otherKey),
	} {
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), codeReinstateKeyRequired) {
			t.Errorf("%s: enrolment answered %d: %s", name, w.Code, w.Body.String())
		}
	}
	again := c.enrolled(c.enrolKeyed(token, "win2:keyed", pub, key))
	if again.AgentID != first.AgentID {
		t.Errorf("the key holder came back as %q, want %q", again.AgentID, first.AgentID)
	}
	query([]any{&trusted}, `SELECT trusted FROM known_devices WHERE id = $1`, known)
	if trusted {
		t.Error("enrolling again after a reinstate left the device trusted")
	}
}

// Lifting a revoke asks for a fresh second factor whatever STEPUP_GATE says.
func TestReinstateNeedsAFreshSecondFactor(t *testing.T) {
	c, _, query := newContinuityHarness(t, "reinstate-mfa-org")
	svc := &Service{db: c.h.db, logger: zap.NewNop(), config: &config.Config{StepUpGate: "off"}}
	session := func(verified string) string {
		var id string
		query([]any{&id}, `INSERT INTO sessions (id, user_id, org_id, client_id, expires_at, mfa_verified_at)
			VALUES (gen_random_uuid(), $1, $2, 'openidx-console', NOW() + INTERVAL '1 day', `+verified+`) RETURNING id::text`,
			c.admin, c.orgID)
		return id
	}
	for name, tc := range map[string]struct {
		session string
		want    int
	}{
		"no second factor": {session("NULL"), http.StatusForbidden},
		"a stale one":      {session("NOW() - INTERVAL '1 day'"), http.StatusForbidden},
		"a fresh one":      {session("NOW()"), http.StatusOK},
	} {
		r := gin.New()
		r.POST("/reinstate", func(g *gin.Context) {
			g.Request = g.Request.WithContext(orgctx.With(g.Request.Context(), orgctx.Org{ID: c.orgID}))
			g.Set("user_id", c.admin)
			g.Set("org_id", c.orgID)
			g.Set("session_id", tc.session)
		}, svc.reinstateGate(), func(g *gin.Context) { g.Status(http.StatusOK) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/reinstate", nil))
		if w.Code != tc.want {
			t.Errorf("%s: answered %d, want %d: %s", name, w.Code, tc.want, w.Body.String())
		}
	}
}

// A person ends their own device's access, and nobody else's.
func TestAUserRevokesOnlyTheirOwnDevice(t *testing.T) {
	c, exec, query := newContinuityHarness(t, "own-revoke-org")
	token := "own-revoke-org-fleet"
	mine := c.enrolled(c.enrol(token, machine("PC-MINE", "win2:mine", "")))
	theirs := c.enrolled(c.enrol(token, machine("PC-THEIRS", "win2:theirs", "")))
	retired := c.enrolled(c.enrol(token, machine("PC-OLD", "win2:old", "")))
	var me, other string
	for i, dst := range []*string{&me, &other} {
		query([]any{dst}, `INSERT INTO users (org_id, username, email, enabled)
			VALUES ($1, $2::text, $2::text || '@example.test', true) RETURNING id::text`,
			c.orgID, []string{"own-me", "own-other"}[i])
	}
	for agent, owner := range map[string]string{mine.AgentID: me, theirs.AgentID: other, retired.AgentID: me} {
		if err := exec(`UPDATE enrolled_agents SET enrolled_by_user_id = $2 WHERE agent_id = $1`, agent, owner); err != nil {
			t.Fatal(err)
		}
	}
	if err := exec(`UPDATE enrolled_agents SET status = 'retired' WHERE agent_id = $1`, retired.AgentID); err != nil {
		t.Fatal(err)
	}

	svc := &Service{db: c.h.db, logger: zap.NewNop()}
	r := gin.New()
	r.POST("/my-devices/:agentId/revoke", func(g *gin.Context) {
		g.Request = g.Request.WithContext(orgctx.With(g.Request.Context(), orgctx.Org{ID: c.orgID}))
		g.Set("user_id", me)
	}, svc.handleRevokeMyDevice)
	revoke := func(agent string) int {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/my-devices/"+agent+"/revoke", nil))
		return w.Code
	}
	status := func(agent string) string {
		var s string
		query([]any{&s}, `SELECT status FROM enrolled_agents WHERE agent_id = $1`, agent)
		return s
	}

	if code := revoke(theirs.AgentID); code != http.StatusNotFound || status(theirs.AgentID) != "active" {
		t.Errorf("another person's device: answered %d, status %q", code, status(theirs.AgentID))
	}
	if code := revoke(retired.AgentID); code != http.StatusConflict || status(retired.AgentID) != "retired" {
		t.Errorf("a retired device: answered %d, status %q", code, status(retired.AgentID))
	}
	if code := revoke(mine.AgentID); code != http.StatusOK || status(mine.AgentID) != agentStatusRevoked {
		t.Fatalf("own device: answered %d, status %q", code, status(mine.AgentID))
	}
	if code := c.config(mine); code != http.StatusForbidden {
		t.Errorf("the revoked device's credential answered %d, want 403", code)
	}
}

// Trust given to the device's own row while its link was gone does not wait
// for the reinstated device: its next enrolment takes that row up again.
func TestReinstateTakesTrustFromAnUnlinkedDevice(t *testing.T) {
	c, exec, query := newContinuityHarness(t, "reinstate-unlinked-org")
	e := c.enrolled(c.enrol("reinstate-unlinked-org-fleet", machine("PC-U", "win2:unlinked", "")))
	if w := c.send(http.MethodDelete, reinstatePath+e.AgentID, nil, nil); w.Code != http.StatusOK {
		t.Fatalf("revoke answered %d", w.Code)
	}
	if err := exec(`INSERT INTO known_devices (id, user_id, fingerprint, name, trusted, org_id)
		SELECT gen_random_uuid(), $1, fp, 'PC-U', true, $2 FROM (
			SELECT 'agent:' || device_id AS fp FROM enrolled_agents WHERE agent_id = $3 UNION ALL SELECT 'fp-browser') f`,
		c.admin, c.orgID, e.AgentID); err != nil {
		t.Fatal(err)
	}
	if w := c.send(http.MethodPost, reinstatePath+e.AgentID+"/reinstate", nil, nil); w.Code != http.StatusOK {
		t.Fatalf("reinstate answered %d: %s", w.Code, w.Body.String())
	}
	var agent, browser bool
	query([]any{&agent, &browser}, `SELECT bool_or(trusted) FILTER (WHERE fingerprint LIKE 'agent:%'),
		bool_or(trusted) FILTER (WHERE fingerprint = 'fp-browser') FROM known_devices WHERE org_id = $1`, c.orgID)
	if agent || !browser {
		t.Errorf("after reinstate the device's row is trusted=%v and another device trusted=%v, want false and true", agent, browser)
	}
}

// Retiring a device while the controller refuses to delete its identity keeps
// the identity named, the row cannot be purged, and the poller removes it. An
// administrator's revoke from the user's page leaves a retired device alone.
func TestRetireKeepsAnIdentityUntilItIsRemoved(t *testing.T) {
	c, exec, query := newContinuityHarness(t, "retire-identity-org")
	e := c.enrolled(c.enrol("retire-identity-org-fleet", machine("PC-I", "win2:identity", "")))
	live := c.enrolled(c.enrol("retire-identity-org-fleet", machine("PC-L", "win2:live", "")))
	if err := exec(`UPDATE enrolled_agents SET enrolled_by_user_id = $1, ziti_identity_id = 'zid-' || agent_id`, c.admin); err != nil {
		t.Fatal(err)
	}
	answer := http.StatusServiceUnavailable
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deleted = append(deleted, r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
			w.WriteHeader(answer)
		}
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	zm := newTestZitiManager(t, srv.URL)
	zm.db = c.h.db
	c.h.zm = zm
	named := func(agent string) (id string) {
		query([]any{&id}, `SELECT COALESCE(ziti_identity_id, '') FROM enrolled_agents WHERE agent_id = $1`, agent)
		return id
	}

	w := c.send(http.MethodPost, reinstatePath+e.AgentID+"/retire", nil, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"network_identity_removed":false`) {
		t.Fatalf("retire answered %d: %s", w.Code, w.Body.String())
	}
	if named(e.AgentID) == "" {
		t.Fatal("retire forgot an identity the controller still has")
	}
	if w := c.send(http.MethodDelete, reinstatePath+e.AgentID+"?purge=1", nil, nil); w.Code != http.StatusConflict {
		t.Errorf("purging it answered %d, want 409", w.Code)
	}
	r := gin.New()
	r.POST("/users/:id/devices/:agentId/revoke", func(g *gin.Context) {
		g.Request = g.Request.WithContext(orgctx.With(g.Request.Context(), orgctx.Org{ID: c.orgID}))
	}, (&Service{db: c.h.db, logger: zap.NewNop()}).handleRevokeUserDevice)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/users/"+c.admin+"/devices/"+e.AgentID+"/revoke", nil))
	var status string
	query([]any{&status}, `SELECT status FROM enrolled_agents WHERE agent_id = $1`, e.AgentID)
	if rec.Code != http.StatusConflict || status != agentStatusRetired {
		t.Errorf("revoking a retired device answered %d and left it %q", rec.Code, status)
	}

	zm.removeRetiredIdentities(c.ctx)
	if named(e.AgentID) == "" {
		t.Error("the poller forgot an identity the controller refused to delete")
	}
	answer, deleted = http.StatusNotFound, nil
	zm.removeRetiredIdentities(c.ctx)
	if named(e.AgentID) != "" || named(live.AgentID) == "" || len(deleted) != 1 || deleted[0] != "zid-"+e.AgentID {
		t.Errorf("the poller deleted %v; retired names %q, live names %q", deleted, named(e.AgentID), named(live.AgentID))
	}
	if w := c.send(http.MethodDelete, reinstatePath+e.AgentID+"?purge=1", nil, nil); w.Code != http.StatusOK {
		t.Errorf("purging it afterwards answered %d", w.Code)
	}
}

// Revoke and retire end a running grace period, so the sweep cannot turn such a
// device back into a suspended one; reinstate still lifts the revoke. The
// poller removes the identity a revoked row still names.
func TestARevokedOrRetiredDeviceDoesNotLapseIntoSuspended(t *testing.T) {
	c, exec, query := newContinuityHarness(t, "revoke-grace-org")
	gone := c.enrolled(c.enrol("revoke-grace-org-fleet", machine("PC-R", "win2:grace-revoked", "")))
	old := c.enrolled(c.enrol("revoke-grace-org-fleet", machine("PC-T", "win2:grace-retired", "")))
	if err := exec(`UPDATE enrolled_agents SET compliance_status = 'grace_period',
		last_report_at = NOW() - INTERVAL '30 hours'`); err != nil {
		t.Fatal(err)
	}
	if w := c.send(http.MethodDelete, reinstatePath+gone.AgentID, nil, nil); w.Code != http.StatusOK {
		t.Fatalf("revoke answered %d", w.Code)
	}
	if w := c.send(http.MethodPost, reinstatePath+old.AgentID+"/retire", nil, nil); w.Code != http.StatusOK {
		t.Fatalf("retire answered %d: %s", w.Code, w.Body.String())
	}
	c.h.enforceExpiredGracePeriods(c.ctx)

	for agent, want := range map[string]string{gone.AgentID: agentStatusRevoked, old.AgentID: agentStatusRetired} {
		var status, compliance string
		query([]any{&status, &compliance},
			`SELECT status, compliance_status FROM enrolled_agents WHERE agent_id = $1`, agent)
		if status != want || compliance != "unknown" {
			t.Errorf("status=%q compliance=%q, want %q and unknown", status, compliance, want)
		}
	}
	if code := c.config(gone); code != http.StatusForbidden {
		t.Errorf("the revoked device's config request answered %d, want 403", code)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()
	zm := newTestZitiManager(t, srv.URL)
	zm.db = c.h.db
	if err := exec(`UPDATE enrolled_agents SET ziti_identity_id = 'zid-kept' WHERE agent_id = $1`, gone.AgentID); err != nil {
		t.Fatal(err)
	}
	zm.removeRetiredIdentities(c.ctx)
	var named string
	query([]any{&named}, `SELECT COALESCE(ziti_identity_id, '') FROM enrolled_agents WHERE agent_id = $1`, gone.AgentID)
	if named != "" {
		t.Errorf("the revoked device still names identity %q", named)
	}
	if w := c.send(http.MethodPost, reinstatePath+gone.AgentID+"/reinstate", nil, nil); w.Code != http.StatusOK {
		t.Errorf("reinstate answered %d: %s", w.Code, w.Body.String())
	}
}
