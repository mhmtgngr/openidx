package access

import (
	"net/http"
	"testing"
)

// An SSH certificate opens a login on the person's own machine, where nothing
// reads the commands. It is refused for an entry whose command rules bind the
// caller, and not for one they do not bind.
func TestAnSSHCertificateIsRefusedWhereCommandRulesApply(t *testing.T) {
	f := newCommandFixture(t)
	add := func(name string) string {
		id := f.sshEntry(name)
		f.exec(`UPDATE pam_entries SET hostname = $1, username = 'deploy' WHERE id = $2`, name+".example.test", id)
		f.exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
			VALUES ($1, $2, 'user', $3, '{view,connect}') ON CONFLICT DO NOTHING`, f.org, id, f.operator)
		return id
	}
	ruled := add("ruled")
	add("free")
	f.rule(map[string]interface{}{"name": "no reboot", "match_type": "prefix", "pattern": "reboot",
		"action": "block", "scope_type": "entry", "scope_value": ruled, "enabled": true})

	ask := func(name string) (int, map[string]interface{}) {
		return f.call(f.operator, http.MethodPost, "/pam/connect/ssh",
			`{"host":"`+name+`.example.test","principal":"deploy"}`)
	}
	if code, body := ask("ruled"); code != http.StatusForbidden || body["code"] != "command_rules_need_broker" {
		t.Errorf("a certificate for an entry with command rules: %d %v, want 403 command_rules_need_broker", code, body)
	}
	if !f.audit.has("pam.ssh_cert_denied", "failure", map[string]interface{}{"code": "command_rules_need_broker"}) {
		t.Error("the refused certificate was not audited")
	}
	if code, body := ask("free"); code == http.StatusForbidden || body["code"] == "command_rules_need_broker" {
		t.Errorf("a certificate for an entry without rules was refused: %d %v", code, body)
	}
}
