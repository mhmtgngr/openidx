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

// The pinned SSH host key is an administrator's, as the pinned RDP certificate
// is: an editor saves the entry with the pin as it is, and nothing else.
func TestOnlyAnAdministratorChangesAPinnedHostKey(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{}), &fakeNet{})
	const pinA, pinB = "ssh-ed25519 AAAAfirst", "ssh-ed25519 AAAAsecond"
	entry := func(name, settings string) string {
		id := f.entry(name, "ssh", "direct", 22, settings)
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', allow_reveal = false, break_glass_enabled = false WHERE id = $1`, id)
		f.exec(`UPDATE pam_entry_grants SET actions = '{view,edit}' WHERE entry_id = $1`, id)
		return id
	}
	put := func(user, id string, settings map[string]any, roles ...string) (int, map[string]interface{}) {
		b, _ := json.Marshal(map[string]any{"name": "hk-" + f.suffix, "entry_type": "ssh",
			"hostname": "10.0.0.20", "port": 22, "settings": settings})
		return f.call(user, http.MethodPut, "/pam/entries/"+id, string(b), roles...)
	}
	stored := func(id string) string {
		return f.scalar(`SELECT settings::text FROM pam_entries WHERE id = $1`, id)
	}
	refused := func(what, id string, settings map[string]any, roles ...string) {
		t.Helper()
		before := stored(id)
		if code, resp := put(f.operator, id, settings, roles...); code != http.StatusForbidden || resp["code"] != "entry_policy_admin_only" {
			t.Errorf("an editor %s: %d %v, want 403 entry_policy_admin_only", what, code, resp)
		}
		if after := stored(id); after != before {
			t.Errorf("an editor %s: settings went from %s to %s", what, before, after)
		}
	}

	for _, key := range []string{"ssh_host_key", "host-key"} {
		pinned := entry("pinned-"+key, `{"`+key+`":"`+pinA+`"}`)
		if code, resp := put(f.operator, pinned, map[string]any{key: pinA, "color-scheme": "gray-black"}); code != http.StatusOK {
			t.Errorf("an editor keeps %s: %d %v, want 200", key, code, resp)
		}
		refused("changes "+key, pinned, map[string]any{key: pinB})
		refused("empties "+key, pinned, map[string]any{key: ""})
		refused("leaves out "+key, pinned, map[string]any{})
		refused("leaves out all settings with "+key, pinned, nil)
		bare := entry("bare-"+key, `{}`)
		refused("adds "+key, bare, map[string]any{key: pinB})
		if code, resp := put(f.operator, bare, map[string]any{key: ""}); code != http.StatusOK {
			t.Errorf("an editor saves an unpinned entry with an empty %s: %d %v, want 200", key, code, resp)
		}
		if code, resp := put(f.admin, pinned, map[string]any{key: pinB}, "admin"); code != http.StatusOK {
			t.Errorf("an administrator changes %s: %d %v, want 200", key, code, resp)
		}
		if code, resp := put(f.admin, pinned, map[string]any{}, "admin"); code != http.StatusOK {
			t.Errorf("an administrator removes %s: %d %v, want 200", key, code, resp)
		}
	}
}

// An editor who is not an administrator cannot send a stored credential to
// another machine: a new address needs a new secret in the same save, and
// linking a credential entry is an administrator's.
func TestAnEditorCannotPointAStoredCredentialElsewhere(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{}), &fakeNet{})
	ring, err := vault.KeyringFromConfig(vault.KeyConfig{
		KEK: base64.StdEncoding.EncodeToString([]byte("pam-retarget-test-kek-0123456789")),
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
			Value: []byte("kept-" + name), CreatedBy: f.admin})
		if err != nil {
			t.Fatal(err)
		}
		return meta.ID
	}
	entry := func(name, secretID string) string {
		id := f.entry(name, "ssh", "direct", 22, `{}`)
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', username = NULL, vault_secret_id = NULLIF($2,'')::uuid, allow_reveal = false, break_glass_enabled = false WHERE id = $1`, id, secretID)
		f.exec(`UPDATE pam_entry_grants SET actions = '{view,edit}' WHERE entry_id = $1`, id)
		return id
	}
	credential := f.scalar(`INSERT INTO pam_entries (org_id, name, entry_type, vault_secret_id)
		VALUES ($1, $2, 'credential', $3) RETURNING id::text`, f.org, "shared-"+f.suffix, secret("shared"))
	put := func(user, id, host string, port int, more map[string]any, roles ...string) (int, map[string]interface{}) {
		req := map[string]any{"name": "rd-" + id, "entry_type": "ssh", "hostname": host, "port": port}
		for k, v := range more {
			req[k] = v
		}
		b, _ := json.Marshal(req)
		return f.call(user, http.MethodPut, "/pam/entries/"+id, string(b), roles...)
	}
	row := func(id string) string {
		return f.scalar(`SELECT concat_ws('|', hostname, port, username, domain, credential_entry_id,
			(SELECT count(*) FROM vault_secret_versions v WHERE v.secret_id = e.vault_secret_id))
			FROM pam_entries e WHERE id = $1`, id)
	}
	refused := func(what, code, user, id, host string, port int, more map[string]any, roles ...string) {
		t.Helper()
		before := row(id)
		if status, resp := put(user, id, host, port, more, roles...); status != http.StatusForbidden || resp["code"] != code {
			t.Errorf("%s: %d %v, want 403 %s", what, status, resp, code)
		}
		if after := row(id); after != before {
			t.Errorf("%s: the entry went from %s to %s", what, before, after)
		}
	}
	allowed := func(what, user, id, host string, port int, more map[string]any, roles ...string) {
		t.Helper()
		if status, resp := put(user, id, host, port, more, roles...); status != http.StatusOK {
			t.Errorf("%s: %d %v, want 200", what, status, resp)
		}
	}
	const needs = "target_change_needs_credential"

	own := entry("own", secret("own"))
	allowed("an editor saves the entry at its address", f.operator, own, "10.0.0.20", 22, nil)
	allowed("an editor leaves the port to the default it is at", f.operator, own, "10.0.0.20", 0, nil)
	refused("an editor changes the hostname", needs, f.operator, own, "10.0.0.66", 22, nil)
	refused("an editor changes the port", needs, f.operator, own, "10.0.0.20", 2222, nil)
	allowed("an editor moves it with a new secret", f.operator, own, "10.0.0.66", 22, map[string]any{"secret": "mine"})

	// The account is part of where a credential goes: no username means root.
	account := entry("account", secret("account"))
	f.exec(`UPDATE pam_entries SET username = 'deploy', domain = 'corp' WHERE id = $1`, account)
	as := func(username, domain string) map[string]any {
		return map[string]any{"username": username, "domain": domain}
	}
	allowed("an editor keeps the account", f.operator, account, "10.0.0.20", 22, as("deploy", "corp"))
	refused("an editor changes the username", needs, f.operator, account, "10.0.0.20", 22, as("root", "corp"))
	refused("an editor leaves the username out", needs, f.operator, account, "10.0.0.20", 22, as("", "corp"))
	refused("an editor changes the domain", needs, f.operator, account, "10.0.0.20", 22, as("deploy", "other"))
	withSecret := as("backup", "corp")
	withSecret["secret"] = "mine"
	allowed("an editor changes the account with a new secret", f.operator, account, "10.0.0.20", 22, withSecret)
	allowed("an administrator changes the username", f.admin, account, "10.0.0.20", 22, as("deploy", "corp"), "admin")

	// An editor through a role is judged the same.
	byRole := entry("role", secret("role"))
	f.exec(`DELETE FROM pam_entry_grants WHERE entry_id = $1`, byRole)
	f.exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
		VALUES ($1, $2, 'role', 'pam-editors', '{edit}')`, f.org, byRole)
	refused("a role's editor changes the hostname", needs, f.operator, byRole, "10.0.0.66", 22, nil, "pam-editors")
	allowed("an administrator changes the hostname", f.admin, byRole, "10.0.0.66", 22, nil, "admin")

	bare := entry("bare", "")
	allowed("an editor moves an entry with no credential", f.operator, bare, "10.0.0.66", 22, nil)

	link := map[string]any{"credential_entry_id": credential}
	refused("an editor links a credential entry", "credential_link_admin_only", f.operator, bare, "10.0.0.66", 22, link)
	allowed("an administrator links a credential entry", f.admin, bare, "10.0.0.66", 22, link, "admin")
	allowed("an editor keeps the link", f.operator, bare, "10.0.0.66", 22, link)
	refused("an editor moves a linked entry", needs, f.operator, bare, "10.0.0.67", 22, link)
	refused("an editor moves a linked entry with a secret the link overrides", needs, f.operator, bare, "10.0.0.67", 22,
		map[string]any{"credential_entry_id": credential, "secret": "mine"})
	allowed("an editor unlinks and moves it", f.operator, bare, "10.0.0.67", 22, nil)

	rotated := secret("rotated")
	f.exec(`INSERT INTO credential_rotation_policies (org_id, secret_id, connector_type) VALUES ($1, $2, 'ssh')`, f.org, rotated)
	rot := entry("rotated", rotated)
	refused("an editor moves an entry whose secret is rotated", "target_change_rotated_credential",
		f.operator, rot, "10.0.0.66", 22, map[string]any{"secret": "mine"})
}

// A save judged against the entry as it was does not land on what an
// administrator changed meanwhile: a pin, a link or a secret put on
// it after the editor's save was judged and before it was written.
func TestAnEditorsSaveDoesNotOverwriteWhatAnAdministratorPutMeanwhile(t *testing.T) {
	f := newExternalPamFixture(t)
	pinPublishGuard(t, newFakeDNS(map[string]string{}), &fakeNet{})
	credential := f.scalar(`INSERT INTO pam_entries (org_id, name, entry_type)
		VALUES ($1, $2, 'credential') RETURNING id::text`, f.org, "late-"+f.suffix)
	secret := f.scalar(`INSERT INTO vault_secrets (org_id, name, type) VALUES ($1, $2, 'password') RETURNING id::text`,
		f.org, "late-"+f.suffix)
	for what, change := range map[string]string{
		"pinned a host key":         `settings = '{"ssh_host_key":"ssh-ed25519 AAAAfirst"}'`,
		"linked a credential entry": `credential_entry_id = '` + credential + `'`,
		"stored a secret":           `vault_secret_id = '` + secret + `'`,
	} {
		id := f.entry("late", "ssh", "direct", 22, `{}`)
		f.exec(`UPDATE pam_entries SET hostname = '10.0.0.20', allow_reveal = false, break_glass_enabled = false WHERE id = $1`, id)
		f.exec(`UPDATE pam_entry_grants SET actions = '{view,edit}' WHERE entry_id = $1`, id)
		tx, err := f.db.Pool.Begin(f.octx())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.octx(), `UPDATE pam_entries SET `+change+` WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
		var pid int
		if err := tx.QueryRow(f.octx(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		done := make(chan int, 1)
		go func() {
			code, _ := f.call(f.operator, http.MethodPut, "/pam/entries/"+id,
				`{"name":"late","entry_type":"ssh","hostname":"10.0.0.66","port":22}`)
			done <- code
		}()
		waiting := false
		for i := 0; i < 200 && !waiting; i++ {
			waiting = f.scalar(`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1::int = ANY (pg_blocking_pids(pid)))::text`, pid) == "true"
			time.Sleep(25 * time.Millisecond)
		}
		if err := tx.Commit(f.octx()); err != nil {
			t.Fatal(err)
		}
		if code := <-done; !waiting || code != http.StatusConflict {
			t.Errorf("an administrator %s during the save: waited %t, %d, want 409", what, waiting, code)
		}
		if host := f.scalar(`SELECT hostname FROM pam_entries WHERE id = $1`, id); host != "10.0.0.20" {
			t.Errorf("an administrator %s during the save: the entry moved to %s", what, host)
		}
	}
}
