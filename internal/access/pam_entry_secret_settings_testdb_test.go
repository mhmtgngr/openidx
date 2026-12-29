package access

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A secret kept in an entry's free-form settings is not sent back by the API,
// to an administrator either, and a save that returns the placeholder keeps it.
func TestAPamEntrysSecretSettingsAreNotReturned(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{"gw.corp.example": "10.0.0.30"}), &fakeNet{})
	const hidden = "hide-me-"
	secrets := []string{"password", "private-key", "passphrase", "gateway-password", "sftp-password",
		"sftp-private-key", "sftp-passphrase", "client-key", "preconnection-blob"}
	settings := map[string]any{"gateway-hostname": "gw.corp.example", "color-depth": "16",
		"password-regex": "assword:", "host-key": "ssh-ed25519 AAAApublic",
		"rdm": map[string]any{"ApiKey": hidden + "api", "List": []any{map[string]any{"ClientSecret": hidden + "list"}}, "Name": "kept"}}
	for _, key := range secrets {
		settings[key] = hidden + key
	}
	raw, _ := json.Marshal(settings)
	id := f.entry("secrets", "rdp", "direct", 3389, string(raw))
	f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', allow_reveal = false, break_glass_enabled = false WHERE id = $1`, id)
	f.exec(`UPDATE pam_entry_grants SET actions = '{view,edit}' WHERE entry_id = $1`, id)
	stored := func() string {
		return f.scalar(`SELECT settings::text FROM pam_entries WHERE id = $1`, id)
	}
	before := stored()

	get := func(user, path string, roles ...string) string {
		t.Helper()
		w := httptest.NewRecorder()
		f.router(user, roles...).ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	for who, roles := range map[string][]string{f.admin: {"admin"}, f.operator: nil, f.external: nil} {
		for _, path := range []string{"/pam/entries/" + id, "/pam/entries"} {
			body := get(who, path, roles...)
			if strings.Contains(body, hidden) {
				t.Errorf("GET %s returns a stored secret: %s", path, body)
			}
			for _, shown := range []string{pamStoredSettingPlaceholder, "assword:", "AAAApublic", `"Name":"kept"`} {
				if !strings.Contains(body, shown) {
					t.Errorf("GET %s lacks %q: %s", path, shown, body)
				}
			}
		}
	}

	var shown struct {
		Settings map[string]any `json:"settings"`
	}
	if err := json.Unmarshal([]byte(get(f.admin, "/pam/entries/"+id, "admin")), &shown); err != nil {
		t.Fatal(err)
	}
	put := func(user string, settings map[string]any, roles ...string) (int, map[string]interface{}) {
		b, _ := json.Marshal(map[string]any{"name": "sec-" + f.suffix, "entry_type": "rdp",
			"hostname": "10.0.0.20", "port": 3389, "settings": settings})
		return f.call(user, http.MethodPut, "/pam/entries/"+id, string(b), roles...)
	}
	// What was read, sent back unchanged, leaves every stored value in place.
	for who, roles := range map[string][]string{f.admin: {"admin"}, f.operator: nil} {
		if code, resp := put(who, shown.Settings, roles...); code != http.StatusOK {
			t.Fatalf("save of what was read: %d %v", code, resp)
		}
		if after := stored(); after != before {
			t.Fatalf("save of what was read changed the settings from %s to %s", before, after)
		}
	}
	// A new value replaces the old one.
	next := map[string]any{}
	for k, v := range shown.Settings {
		next[k] = v
	}
	next["sftp-password"] = ""
	next["gateway-password"] = "fresh"
	if code, resp := put(f.admin, next, "admin"); code != http.StatusOK {
		t.Fatalf("save of a new gateway password: %d %v", code, resp)
	}
	if got := f.scalar(`SELECT concat_ws('|', settings->>'gateway-password', settings->>'sftp-password', settings->>'password') FROM pam_entries WHERE id = $1`, id); got != "fresh||"+hidden+"password" {
		t.Errorf("stored after a change: %q", got)
	}
	if code, resp := put(f.operator, map[string]any{"gateway-password": "other"}); code != http.StatusForbidden {
		t.Errorf("an editor changes the gateway password: %d %v, want 403", code, resp)
	}

	// The placeholder stands only for a value stored under the same name.
	refused := func(what string, code int, resp map[string]interface{}) {
		t.Helper()
		if code != http.StatusBadRequest || resp["code"] != "setting_placeholder_unknown" {
			t.Errorf("%s: %d %v, want 400 setting_placeholder_unknown", what, code, resp)
		}
	}
	code, resp := put(f.admin, map[string]any{"other-password": pamStoredSettingPlaceholder}, "admin")
	refused("a placeholder under another name", code, resp)
	b, _ := json.Marshal(map[string]any{"name": "new-" + f.suffix, "entry_type": "rdp", "hostname": "10.0.0.20",
		"settings": map[string]any{"gateway-password": pamStoredSettingPlaceholder}})
	code, resp = f.call(f.admin, http.MethodPost, "/pam/entries", string(b), "admin")
	refused("a placeholder on a new entry", code, resp)

	if !f.audit.has("pam.entry_updated", "success", nil) {
		t.Fatal("no pam.entry_updated event reached the audit service")
	}
	f.audit.mu.Lock()
	defer f.audit.mu.Unlock()
	events, _ := json.Marshal(f.audit.events)
	if strings.Contains(string(events), hidden) || strings.Contains(string(events), "fresh") {
		t.Errorf("an audit event carries a secret setting: %s", events)
	}
}
