package access

import (
	"net/http"
	"testing"

	"github.com/openidx/openidx/internal/accessdecision"
)

// The organization's rules and the device gate bind every way into a
// privileged entry, not only its Connect: the browser terminal, a Windows
// application on the host, and an SSH certificate.
func TestEveryLaunchPathKeepsTheOrganizationsRules(t *testing.T) {
	f := newExternalPamFixture(t)
	policy := func(approval, record bool) {
		t.Helper()
		f.exec(`INSERT INTO org_pam_policy (org_id, max_session_hours, require_approval_internal, record_internal, launch_approval_window_minutes)
			VALUES ($1, 8, $2, $3, 60)
			ON CONFLICT (org_id) DO UPDATE SET require_approval_internal = $2, record_internal = $3`, f.org, approval, record)
	}
	gate := f.svc.config.PAMDeviceGate
	t.Cleanup(func() { policy(false, false); f.svc.config.PAMDeviceGate = gate })
	grant := func(entry string) {
		f.exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
			VALUES ($1, $2, 'user', $3, '{view,connect}')`, f.org, entry, f.operator)
	}

	name := "gates-" + f.suffix
	code, body := f.call(f.admin, http.MethodPost, "/pam/entries",
		`{"name":"`+name+`","entry_type":"ssh","hostname":"`+name+`.example.test","username":"deploy"}`, "admin")
	ssh, _ := body["id"].(string)
	if code != http.StatusCreated || ssh == "" {
		t.Fatalf("create the SSH entry: %d %v", code, body)
	}
	f.exec(`UPDATE pam_entries SET reach_mode = 'ziti' WHERE id = $1`, ssh)
	f.interceptPort(ssh)
	grant(ssh)
	host := f.entry("gates-host-"+f.suffix, "rdp", "ziti", 3389, `{}`)
	app := f.scalar(`INSERT INTO windows_apps (org_id, host_entry_id, alias, display_name)
		VALUES ($1, $2, $3, 'Gates') RETURNING id::text`, f.org, host, name)

	paths := map[string]func() (int, map[string]interface{}){
		"the browser terminal": func() (int, map[string]interface{}) {
			return f.call(f.operator, http.MethodGet, "/pam/entries/"+ssh+"/ws", "")
		},
		"an SSH certificate": func() (int, map[string]interface{}) {
			return f.call(f.operator, http.MethodPost, "/pam/connect/ssh", `{"host":"`+name+`.example.test","principal":"deploy"}`)
		},
		"a Windows application": func() (int, map[string]interface{}) {
			// A host runs one session at a time; the one before is over.
			f.exec(`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW() WHERE entry_id = $1`, host)
			return f.call(f.operator, http.MethodPost, "/pam/apps/"+app+"/launch", "{}")
		},
	}
	// The gate each asks last before it opens anything answers differently per
	// path, so "let through" is read as "not refused by this rule".
	for path, open := range paths {
		policy(false, false)
		f.svc.config.PAMDeviceGate = "off"
		if code, body := open(); body["approval_required"] == true || body["code"] == "recorded_entry_needs_broker" || body["code"] == accessdecision.ReasonDeviceTrust {
			t.Errorf("%s, no rules: %d %v", path, code, body)
		}

		f.svc.config.PAMDeviceGate = "enforce"
		if code, body := open(); code != http.StatusForbidden || body["code"] != accessdecision.ReasonDeviceTrust {
			t.Errorf("%s with no live device: %d %v, want 403 by the device gate", path, code, body)
		}
		f.svc.config.PAMDeviceGate = "off"

		if path != "a Windows application" {
			policy(false, true)
			if code, body := open(); code != http.StatusForbidden || body["code"] != "recorded_entry_needs_broker" {
				t.Errorf("%s where every session is recorded: %d %v, want 403 recorded_entry_needs_broker", path, code, body)
			}
		}
	}

	policy(true, false)
	if code, body := paths["the browser terminal"](); code != http.StatusForbidden || body["approval_required"] != true {
		t.Errorf("the browser terminal where every session needs approval: %d %v", code, body)
	}
	if code, body := paths["a Windows application"](); code != http.StatusForbidden || body["approval_required"] != true {
		t.Errorf("a Windows application where every session needs approval: %d %v", code, body)
	}

	policy(false, true)
	if code, body := paths["a Windows application"](); code != http.StatusOK || body["recorded"] == false {
		t.Errorf("a Windows application where every session is recorded: %d %v, want it opened and recorded", code, body)
	}
	if code, body := f.call(f.operator, http.MethodGet, "/pam/broker/status", ""); code != http.StatusOK || body["records_every_session"] != true {
		t.Errorf("the broker's status does not say every session is recorded: %d %v", code, body)
	}
}
