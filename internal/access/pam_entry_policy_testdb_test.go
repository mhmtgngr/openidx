package access

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/vault"
)

// readPamEntry is the entry as the API shows it, which a client sends back.
func (f *externalPamFixture) readPamEntry(user, id string) map[string]any {
	f.t.Helper()
	code, body := f.call(user, http.MethodGet, "/pam/entries/"+id, "")
	if code != http.StatusOK {
		f.t.Fatalf("GET entry: %d %v", code, body)
	}
	if e, ok := body["entry"].(map[string]interface{}); ok {
		return e
	}
	return body
}

// savePamEntry sends the entry as user reads it, with change applied.
func (f *externalPamFixture) savePamEntry(user, id string, change func(map[string]any), roles ...string) (int, map[string]interface{}) {
	f.t.Helper()
	body := f.readPamEntry(f.operator, id)
	if change != nil {
		change(body)
	}
	b, _ := json.Marshal(body)
	return f.call(user, http.MethodPut, "/pam/entries/"+id, string(b), roles...)
}

func (f *externalPamFixture) pamRow(id string) string {
	return f.scalar(`SELECT (to_jsonb(e) - 'updated_at')::text FROM pam_entries e WHERE id = $1`, id)
}

func (f *externalPamFixture) pamFolder(name string) string {
	return f.scalar(`INSERT INTO pam_folders (org_id, name) VALUES ($1, $2) RETURNING id::text`, f.org, name+"-"+f.suffix)
}

// editableEntry is an entry the operator holds view and edit on.
func (f *externalPamFixture) editableEntry(name, entryType, reach, settings string) string {
	id := f.entry(name, entryType, reach, 22, settings)
	f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20' WHERE id = $1`, id)
	f.exec(`UPDATE pam_entry_grants SET actions = '{view,edit}' WHERE entry_id = $1`, id)
	return id
}

// What an administrator decided about an entry's protection, and the folder
// whose rules cover it, are not an edit grant's to change.
func TestAnEditGrantDoesNotChangeAnEntrysProtection(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{}), &fakeNet{})
	home, other := f.pamFolder("home"), f.pamFolder("other")
	const fp = "sha256:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"

	set := func(key string, v any) func(map[string]any) {
		return func(b map[string]any) { b[key] = v }
	}
	without := func(key string) func(map[string]any) {
		return func(b map[string]any) { delete(b, key) }
	}
	setting := func(key string, v any) func(map[string]any) {
		return func(b map[string]any) {
			s := b["settings"].(map[string]any)
			if v == nil {
				delete(s, key)
				return
			}
			s[key] = v
		}
	}
	const stored = `{"security":"nla","remote-app":"||app","read-only":"true","color-depth":"16"}`
	cases := []struct {
		what, entryType, field string
		change                 func(map[string]any)
	}{
		{"turns reveal off", "ssh", "allow_reveal", set("allow_reveal", false)},
		{"leaves reveal out", "ssh", "allow_reveal", without("allow_reveal")},
		{"asks for approval", "ssh", "require_approval", set("require_approval", true)},
		{"turns recording on", "ssh", "record_session", set("record_session", true)},
		{"asks for a moderator", "ssh", "require_moderator", set("require_moderator", true)},
		{"turns dual control on", "ssh", "dual_control_required", set("dual_control_required", true)},
		{"turns exclusive checkout on", "ssh", "exclusive_checkout", set("exclusive_checkout", true)},
		{"turns break glass off", "ssh", "break_glass_enabled", set("break_glass_enabled", false)},
		{"moves it to another folder", "ssh", "folder_id", set("folder_id", other)},
		{"moves it to the root", "ssh", "folder_id", without("folder_id")},
		{"changes its tags", "ssh", "tags", set("tags", []string{"lab"})},
		{"removes its tags", "ssh", "tags", set("tags", []string{})},
		{"opens it in the browser terminal", "ssh", "renderer", set("renderer", "wasm-ssh")},
		{"closes copy", "ssh", "allow_copy", set("allow_copy", false)},
		{"closes paste", "ssh", "allow_paste", set("allow_paste", false)},
		{"opens file transfer", "ssh", "allow_file_transfer", set("allow_file_transfer", true)},
		{"stops checking the certificate", "rdp", "rdp_cert_mode", set("rdp_cert_mode", "ignore")},
		{"pins a certificate", "rdp", "rdp_cert_fingerprints", set("rdp_cert_fingerprints", []string{fp})},
		{"changes the security mode", "rdp", "settings.security", setting("security", "any")},
		{"removes the RemoteApp", "rdp", "settings.remote-app", setting("remote-app", nil)},
		{"empties read-only", "ssh", "settings.read-only", setting("read-only", "")},
		{"adds a command", "ssh", "settings.command", setting("command", "/bin/sh")},
		{"adds a setting nobody listed", "ssh", "settings.anything-new", setting("anything-new", "1")},
	}
	for _, tc := range cases {
		id := f.editableEntry("pol", tc.entryType, "direct", stored)
		f.exec(`UPDATE pam_entries SET folder_id = $2, tags = '{prod}' WHERE id = $1`, id, home)
		before := f.pamRow(id)
		code, resp := f.savePamEntry(f.operator, id, tc.change)
		if code != http.StatusForbidden || resp["code"] != "entry_policy_admin_only" || resp["field"] != tc.field {
			t.Errorf("an editor %s: %d %v, want 403 entry_policy_admin_only for %s", tc.what, code, resp, tc.field)
		}
		if after := f.pamRow(id); after != before {
			t.Errorf("an editor %s: the entry went from %s to %s", tc.what, before, after)
		}
		if code, resp := f.savePamEntry(f.admin, id, tc.change, "admin"); code != http.StatusOK {
			t.Errorf("an administrator %s: %d %v, want 200", tc.what, code, resp)
		}
		if f.pamRow(id) == before {
			t.Errorf("an administrator %s: the entry did not change", tc.what)
		}
	}

	// What describes the entry is the editor's, and everything else unchanged passes.
	id := f.editableEntry("desc", "rdp", "direct", stored)
	f.exec(`UPDATE pam_entries SET folder_id = $2, tags = '{prod}', require_approval = true, record_session = true,
		rdp_cert_mode = 'pin', rdp_cert_fingerprints = ARRAY[$3], allow_copy = false WHERE id = $1`, id, home, fp)
	if code, resp := f.savePamEntry(f.operator, id, nil); code != http.StatusOK {
		t.Errorf("an editor saves the entry as it is: %d %v, want 200", code, resp)
	}
	code, resp := f.savePamEntry(f.operator, id, func(b map[string]any) {
		b["name"], b["description"], b["username"], b["domain"] = "renamed-"+f.suffix, "rack 4", "ops", "corp"
		s := b["settings"].(map[string]any)
		s["color-depth"], s["font-name"] = "24", "monospace"
		delete(b, "require_moderator")
		delete(b, "allow_copy")
		delete(b, "rdp_cert_mode")
	})
	if code != http.StatusOK {
		t.Errorf("an editor describes the entry: %d %v, want 200", code, resp)
	}
	if got := f.scalar(`SELECT concat_ws('|', description, username, settings->>'color-depth', require_approval, allow_copy, rdp_cert_mode)
		FROM pam_entries WHERE id = $1`, id); got != "rack 4|ops|24|t|f|pin" {
		t.Errorf("after an editor's description: %s", got)
	}
}

// A website entry's stored password follows its URL's origin as a session
// entry's follows its hostname.
func TestAnEditorCannotPointAWebsitesPasswordElsewhere(t *testing.T) {
	f := newExternalPamFixture(t)
	ring, err := vault.KeyringFromConfig(vault.KeyConfig{
		KEK: base64.StdEncoding.EncodeToString([]byte("pam-website-test-kek-0123456789x")),
	})
	if err != nil {
		t.Fatal(err)
	}
	vaultSvc, err := vault.NewService(f.db, ring, nil, time.Minute, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	f.svc.SetVaultService(vaultSvc)
	secret := func(name string) string {
		meta, err := vaultSvc.Store(f.octx(), vault.StoreInput{Name: name + "-" + f.suffix, Type: "password",
			Value: []byte("kept"), CreatedBy: f.admin})
		if err != nil {
			t.Fatal(err)
		}
		return meta.ID
	}
	const home = "https://portal.example.test/login"
	site := func(name, secretID string) string {
		id := f.editableEntry(name, "website", "direct", `{}`)
		f.exec(`UPDATE pam_entries SET url = $3, vault_secret_id = NULLIF($2,'')::uuid WHERE id = $1`, id, secretID, home)
		return id
	}
	to := func(url string) func(map[string]any) {
		return func(b map[string]any) { b["url"] = url }
	}
	url := func(id string) string { return f.scalar(`SELECT url FROM pam_entries WHERE id = $1`, id) }
	refused := func(what, code, id string, change func(map[string]any)) {
		t.Helper()
		before := url(id)
		if status, resp := f.savePamEntry(f.operator, id, change); status != http.StatusForbidden || resp["code"] != code {
			t.Errorf("%s: %d %v, want 403 %s", what, status, resp, code)
		}
		if after := url(id); after != before {
			t.Errorf("%s: the URL went from %s to %s", what, before, after)
		}
	}
	allowed := func(what, user, id string, change func(map[string]any), roles ...string) {
		t.Helper()
		if status, resp := f.savePamEntry(user, id, change, roles...); status != http.StatusOK {
			t.Errorf("%s: %d %v, want 200", what, status, resp)
		}
	}
	const needs = "target_change_needs_credential"

	own := site("own", secret("own"))
	allowed("another page of the site", f.operator, own, to("https://portal.example.test/other?a=1"))
	allowed("the default port spelled out", f.operator, own, to("HTTPS://Portal.Example.Test:443/login"))
	for what, next := range map[string]string{
		"another host":             "https://evil.example.test/login",
		"another port":             "https://portal.example.test:8443/login",
		"plain http":               "http://portal.example.test/login",
		"the old host as userinfo": "https://portal.example.test@evil.example.test/",
		"a backslash":              `https://evil.example.test\@portal.example.test/`,
		"no scheme":                "evil.example.test",
		"a non-ASCII look-alike":   "https://portal.example.teſt/",
	} {
		refused("an editor moves the URL to "+what, needs, own, to(next))
	}
	allowed("a new password in the same save", f.operator, own, func(b map[string]any) {
		b["url"], b["secret"] = "https://new.example.test/", "mine"
	})

	rotated := secret("rotated")
	f.exec(`INSERT INTO credential_rotation_policies (org_id, secret_id, connector_type) VALUES ($1, $2, 'ssh')`, f.org, rotated)
	refused("an editor moves a rotated password", "target_change_rotated_credential", site("rot", rotated), func(b map[string]any) {
		b["url"], b["secret"] = "https://new.example.test/", "mine"
	})
	linked := site("linked", "")
	f.exec(`UPDATE pam_entries SET credential_entry_id = (SELECT id FROM pam_entries WHERE id <> $1 AND org_id = $2 LIMIT 1) WHERE id = $1`, linked, f.org)
	f.exec(`UPDATE pam_entries SET entry_type = 'credential' WHERE id = (SELECT credential_entry_id FROM pam_entries WHERE id = $1)`, linked)
	refused("an editor moves a linked password", needs, linked, to("https://new.example.test/"))

	allowed("an editor moves a site with no password", f.operator, site("bare", ""), to("https://new.example.test/"))
	moved := site("admin", secret("admin"))
	allowed("an administrator moves the URL", f.admin, moved, to("https://new.example.test/"), "admin")
}

// An entry on the overlay has an address an administrator published there.
func TestAnEditGrantDoesNotChangeAnOverlayEntrysTarget(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{}), &fakeNet{})
	id := f.editableEntry("ov", "ssh", "ziti", `{}`)
	svc := pamZitiServiceName(id)
	f.exec(`UPDATE pam_entries SET ziti_service_name = $2 WHERE id = $1`, id, svc)
	ctrl := &hostConfigController{service: svc, address: "10.0.0.20", port: 22}
	f.controller(ctrl)
	for field, v := range map[string]any{"hostname": "10.0.0.66", "port": 2222} {
		code, resp := f.savePamEntry(f.operator, id, func(b map[string]any) { b[field] = v })
		if code != http.StatusForbidden || resp["code"] != "entry_policy_admin_only" || resp["field"] != field {
			t.Errorf("an editor changes the overlay %s: %d %v", field, code, resp)
		}
	}
	if ctrl.target() != "10.0.0.20:22" {
		t.Errorf("a refused change reached the overlay: %s", ctrl.target())
	}
	if code, resp := f.savePamEntry(f.operator, id, nil); code != http.StatusOK {
		t.Errorf("an editor saves the overlay entry as it is: %d %v", code, resp)
	}
	if code, resp := f.savePamEntry(f.admin, id, func(b map[string]any) { b["hostname"] = "10.0.0.66" }, "admin"); code != http.StatusOK {
		t.Errorf("an administrator moves the overlay entry: %d %v", code, resp)
	}
}

// A save judged against the entry as it was does not undo what an
// administrator decided meanwhile.
func TestAnEditorsSaveDoesNotUndoAPolicyChangedMeanwhile(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{}), &fakeNet{})
	folder := f.pamFolder("late")
	for what, change := range map[string]string{
		"turned reveal off":     `allow_reveal = false`,
		"asked for approval":    `require_approval = true`,
		"turned recording on":   `record_session = true`,
		"asked for a moderator": `require_moderator = true`,
		"turned dual control":   `dual_control_required = true`,
		"made checkout single":  `exclusive_checkout = true`,
		"turned break glass":    `break_glass_enabled = false`,
		"moved it":              `folder_id = '` + folder + `'`,
		"tagged it":             `tags = '{prod}'`,
		"set the renderer":      `renderer = 'wasm-ssh'`,
		"closed copy":           `allow_copy = false`,
		"closed paste":          `allow_paste = false`,
		"opened transfer":       `allow_file_transfer = true`,
		"set the cert mode":     `rdp_cert_mode = 'ignore'`,
		"pinned a certificate":  `rdp_cert_fingerprints = '{sha256:00}'`,
		"set the URL":           `url = 'https://portal.example.test/'`,
	} {
		id := f.editableEntry("race", "ssh", "direct", `{}`)
		body, _ := json.Marshal(f.readPamEntry(f.operator, id))
		code := f.saveDuring(id, change, string(body))
		if code != http.StatusConflict {
			t.Errorf("an administrator %s during the save: %d, want 409", what, code)
		}
	}
}

// saveDuring sends the operator's save while an administrator's change to the
// row is not yet committed, and commits it once the save waits on the row.
func (f *externalPamFixture) saveDuring(id, change, body string) int {
	f.t.Helper()
	tx, err := f.db.Pool.Begin(f.octx())
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := tx.Exec(f.octx(), `UPDATE pam_entries SET `+change+` WHERE id = $1`, id); err != nil {
		f.t.Fatal(err)
	}
	var pid int
	if err := tx.QueryRow(f.octx(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		f.t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		code, _ := f.call(f.operator, http.MethodPut, "/pam/entries/"+id, body)
		done <- code
	}()
	waiting := false
	for i := 0; i < 200 && !waiting; i++ {
		waiting = f.scalar(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1::int = ANY (pg_blocking_pids(pid)))::text`, pid) == "true"
		time.Sleep(25 * time.Millisecond)
	}
	if err := tx.Commit(f.octx()); err != nil {
		f.t.Fatal(err)
	}
	code := <-done
	if !waiting {
		f.t.Errorf("the save did not wait for the row (%s)", change)
	}
	return code
}
