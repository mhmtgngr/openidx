package access

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/diagnose"
)

func postDiagnoseTarget(s *Service, userID string, roles []string, body string) (int, map[string]interface{}, string) {
	c, w := assistContext("/api/v1/access/my/diagnose/target", userID, roles)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/access/my/diagnose/target", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
	s.handleMyDiagnoseTarget(c)
	var out map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.String()
}

// rungs renders a JSON ladder as "network=pass agent=fail ...".
func rungs(ladder interface{}) string {
	list, _ := ladder.([]interface{})
	var parts []string
	for _, r := range list {
		m := r.(map[string]interface{})
		parts = append(parts, m["stage"].(string)+"="+m["state"].(string))
	}
	return strings.Join(parts, " ")
}

func TestDiagnoseTarget(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	s.config = &config.Config{AgentLivenessTimeout: "10m"}
	probe := &fakeProbe{open: true}
	s.assistProbe = assistProbes{probe: probe.probe}
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed (%s): %v", q, err)
		}
	}
	const groupBody = `{"group":["Servers","Türk Telekom"]}`

	// --- the person has no device yet ---
	t.Run("NoDeviceIsAdviceForABrowserEntry", func(t *testing.T) {
		// A privileged entry is brokered in the browser: with no device gate
		// it opens without the person's device, so "no device" is advice and
		// the entry itself is judged.
		code, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entGranted+`"}`)
		if code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
		v := body["verdict"].(map[string]interface{})
		want := "network=unknown agent=advisory tunnel=unknown device_trust=unknown person=pass entitlement=pass service=fail"
		if got := rungs(v["ladder"]); got != want || body["first_failing_stage"] != "service" {
			t.Errorf("first=%v ladder=%s", body["first_failing_stage"], got)
		}
		if tg := body["target"].(map[string]interface{}); tg["name"] != "PRTG Server 1" || tg["id"] != "pam:"+entGranted {
			t.Errorf("target = %v", tg)
		}
	})
	t.Run("NoDeviceStopsWhenTheDeviceGateEnforces", func(t *testing.T) {
		s.config = &config.Config{AgentLivenessTimeout: "10m", PAMDeviceGate: "enforce"}
		defer func() { s.config = &config.Config{AgentLivenessTimeout: "10m"} }()
		_, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entGranted+`"}`)
		v := body["verdict"].(map[string]interface{})
		want := "network=unknown agent=fail tunnel=skipped device_trust=skipped person=skipped entitlement=skipped service=skipped"
		if got := rungs(v["ladder"]); got != want || body["first_failing_stage"] != "agent" {
			t.Errorf("first=%v ladder=%s (%s)", body["first_failing_stage"], got, raw)
		}
	})
	t.Run("HiddenIs404LikeMissing", func(t *testing.T) {
		c1, _, hidden := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entHidden+`"}`)
		c2, _, missing := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:99999999-0000-0000-0000-000000000000"}`)
		if c1 != 404 || c2 != 404 || hidden != missing {
			t.Errorf("%d %q vs %d %q", c1, hidden, c2, missing)
		}
		c3, _, grp := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"group":["Nowhere"]}`)
		if c3 != 404 || grp != missing {
			t.Errorf("unknown group: %d %q", c3, grp)
		}
	})
	t.Run("GroupWithoutDeviceStillListsBrowserPlaces", func(t *testing.T) {
		code, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, groupBody)
		if code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
		targets, _ := body["targets"].([]interface{})
		dev := body["device"].(map[string]interface{})
		if len(targets) != 1 || rungs(dev["ladder"]) != "network=unknown agent=fail tunnel=skipped device_trust=skipped" {
			t.Errorf("targets=%v device=%s", targets, rungs(dev["ladder"]))
		}
		if g := body["group"].(map[string]interface{}); g["count"] != float64(1) {
			t.Errorf("group = %v", g)
		}
	})
	t.Run("GroupStopsAtTheDeviceWhenEveryPlaceNeedsIt", func(t *testing.T) {
		s.config = &config.Config{AgentLivenessTimeout: "10m", PAMDeviceGate: "enforce"}
		defer func() { s.config = &config.Config{AgentLivenessTimeout: "10m"} }()
		_, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, groupBody)
		if targets, _ := body["targets"].([]interface{}); len(targets) != 0 {
			t.Errorf("every place needs the device and it has none, yet places were listed: %s", raw)
		}
	})
	t.Run("BadBody", func(t *testing.T) {
		for _, b := range []string{`{}`, `{"target":"pam:x","group":["a"]}`, `not json`} {
			if code, _, _ := postDiagnoseTarget(s, assistUser, []string{"user"}, b); code != 400 {
				t.Errorf("%s: %d", b, code)
			}
		}
	})
	t.Run("Unauthenticated", func(t *testing.T) {
		if code, _, _ := postDiagnoseTarget(s, "", nil, `{"target":"pam:`+entGranted+`"}`); code != 401 {
			t.Errorf("no user: %d", code)
		}
	})

	// --- now give the person a healthy, reporting device ---
	exec(`INSERT INTO enrolled_agents (org_id, agent_id, device_id, auth_token_hash, status, compliance_status, enrolled_by_user_id, last_report_at, tunnel_status)
	      VALUES ($1::uuid, 'agent-assist', 'agent-assist', md5('agent-assist'), 'active', 'compliant', $2::uuid, NOW(), jsonb_build_object('state','healthy'))`,
		assistOrgA, assistUser)
	doc, _ := json.Marshal(diagnose.BundleFromCodes(nil))
	exec(`INSERT INTO agent_diagnostics (org_id, agent_id, bundle, collected_at)
	      VALUES ($1::uuid, 'agent-assist', jsonb_set($2::jsonb, '{collected_at}', to_jsonb(NOW())), NOW())`, assistOrgA, string(doc))

	t.Run("HealthyDeviceReachesTheServiceRung", func(t *testing.T) {
		code, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entGranted+`"}`)
		if code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
		v := body["verdict"].(map[string]interface{})
		want := "network=pass agent=pass tunnel=pass device_trust=pass person=pass entitlement=pass service=fail"
		if got := rungs(v["ladder"]); got != want || body["first_failing_stage"] != "service" {
			t.Fatalf("first=%v ladder=%s (%s)", body["first_failing_stage"], got, raw)
		}
		if !strings.Contains(raw, "CREDENTIAL_MISSING") || strings.Contains(raw, "TARGET_PORT_CLOSED") {
			t.Errorf("fixture entry has no account and an open port: %s", raw)
		}
		if strings.Contains(raw, "198.51.100.17") {
			t.Errorf("answer carries the address: %s", raw)
		}
		// It says when the device last reported, so the tray can wait for the next.
		at, _ := body["reported_at"].(string)
		if when, err := time.Parse(time.RFC3339Nano, at); err != nil || time.Since(when) > 2*time.Minute {
			t.Errorf("reported_at = %q (%v)", at, err)
		}
	})
	t.Run("ClosedPort", func(t *testing.T) {
		s.assistProbe = assistProbes{probe: (&fakeProbe{open: false}).probe}
		defer func() { s.assistProbe = assistProbes{probe: probe.probe} }()
		_, _, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entGranted+`"}`)
		if !strings.Contains(raw, "TARGET_PORT_CLOSED") {
			t.Errorf("closed port not reported: %s", raw)
		}
	})
	t.Run("ApprovalFailsOnEntitlement", func(t *testing.T) {
		_, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entApproval+`"}`)
		if body["first_failing_stage"] != "entitlement" || !strings.Contains(raw, "APPROVAL_REQUIRED") {
			t.Errorf("first=%v %s", body["first_failing_stage"], raw)
		}
	})
	t.Run("ViewOnlyIsNotAssigned", func(t *testing.T) {
		_, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entViewOnly+`"}`)
		if body["first_failing_stage"] != "entitlement" || !strings.Contains(raw, "NOT_ASSIGNED") {
			t.Errorf("first=%v %s", body["first_failing_stage"], raw)
		}
	})
	t.Run("GroupPerTarget", func(t *testing.T) {
		code, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, groupBody)
		targets, _ := body["targets"].([]interface{})
		if code != 200 || len(targets) != 1 {
			t.Fatalf("%d %s", code, raw)
		}
		tg := targets[0].(map[string]interface{})
		causes, _ := tg["causes"].([]interface{})
		if tg["name"] != "PRTG Server 1" || tg["first_failing_stage"] != "service" || len(causes) != 1 || causes[0] != "CREDENTIAL_MISSING" {
			t.Errorf("target = %v", tg)
		}
		dev := body["device"].(map[string]interface{})
		if rungs(dev["ladder"]) != "network=pass agent=pass tunnel=pass device_trust=pass" {
			t.Errorf("device = %s", rungs(dev["ladder"]))
		}
		if g := body["group"].(map[string]interface{}); g["truncated"] != false {
			t.Errorf("group = %v", g)
		}
	})
	t.Run("LinkNodeHasUnknownTargetRungs", func(t *testing.T) {
		c, _ := assistContext("/x", assistUser, []string{"user"})
		m, err := s.assistMap(c, assistOrgA, assistUser)
		if err != nil {
			t.Fatal(err)
		}
		var link string
		for _, n := range m.Nodes {
			if strings.HasPrefix(n.ID, "link:") {
				link = n.ID
			}
		}
		code, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"`+link+`"}`)
		if code != 200 {
			t.Fatalf("%d %s", code, raw)
		}
		v := body["verdict"].(map[string]interface{})
		if got := rungs(v["ladder"]); !strings.HasSuffix(got, "person=unknown entitlement=unknown service=unknown") {
			t.Errorf("ladder = %s", got)
		}
	})
	t.Run("FolderJudgesTheDeviceLikeASingleTarget", func(t *testing.T) {
		// A device that fails posture, with no rule asking for a trusted
		// device: one place passes device_trust, so the folder must too.
		exec(`UPDATE enrolled_agents SET compliance_status = 'non_compliant' WHERE agent_id = 'agent-assist'`)
		defer exec(`UPDATE enrolled_agents SET compliance_status = 'compliant' WHERE agent_id = 'agent-assist'`)
		_, one, raw1 := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entGranted+`"}`)
		if one["first_failing_stage"] != "service" {
			t.Fatalf("single target: %s", raw1)
		}
		_, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, groupBody)
		if targets, _ := body["targets"].([]interface{}); len(targets) != 1 {
			t.Errorf("the folder hid its places behind a device rung a single place passes: %s", raw)
		}
	})
	t.Run("AnswersNameTheDeviceAndItsLastReport", func(t *testing.T) {
		exec(`WITH kd AS (INSERT INTO known_devices (user_id, fingerprint, name, trusted, org_id)
		                    VALUES ($1::uuid, 'fp-agent-assist', 'WS-ASSIST', false, $2::uuid) RETURNING id)
		      UPDATE enrolled_agents SET known_device_id = (SELECT id FROM kd) WHERE agent_id = 'agent-assist'`, assistUser, assistOrgA)
		defer exec(`UPDATE enrolled_agents SET known_device_id = NULL WHERE agent_id = 'agent-assist'`)
		_, one, raw1 := postDiagnoseTarget(s, assistUser, []string{"user"}, `{"target":"pam:`+entGranted+`"}`)
		if one["device_name"] != "WS-ASSIST" {
			t.Errorf("single target: %s", raw1)
		}
		_, body, raw := postDiagnoseTarget(s, assistUser, []string{"user"}, groupBody)
		dev, _ := body["device"].(map[string]interface{})
		at, _ := dev["reported_at"].(string)
		if when, err := time.Parse(time.RFC3339Nano, at); err != nil || time.Since(when) > 2*time.Minute ||
			dev["device_name"] != "WS-ASSIST" || dev["agent_id"] != "agent-assist" {
			t.Errorf("folder device: %s", raw)
		}
	})
	t.Run("SomeoneElsesDeviceIs404", func(t *testing.T) {
		code, _, _ := postDiagnoseTarget(s, assistOther, []string{"admin"}, `{"target":"pam:`+entGranted+`","agent_id":"agent-assist"}`)
		if code != 404 {
			t.Errorf("another person's device: %d", code)
		}
	})
}
