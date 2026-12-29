package access

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// The browser terminal reads the same pins the command gate does: ssh_host_key,
// or the known_hosts line in host-key.
func TestTheBrowserTerminalHonoursAKnownHostsPin(t *testing.T) {
	f := newCommandFixture(t)
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(f.target.HostKey))
	if err != nil {
		t.Fatal(err)
	}
	line := knownhosts.Line([]string{"maint.example.test"}, key)

	// The fixture requires a pin, so an entry whose pin went unread would be
	// refused here.
	pinned := f.sshEntry("kh-pin")
	settings, _ := json.Marshal(map[string]string{"host-key": line})
	f.exec(`UPDATE pam_entries SET settings = $2::jsonb WHERE id = $1`, pinned, string(settings))
	f.browserShell(f.operator, pinned).run(t, "true", "browser")

	// And the pin is enforced where none is required: another key is refused.
	f.svc.config.PAMSSHRequireHostKey = false
	for name, bad := range map[string]any{
		"another host's key": knownhosts.Line([]string{"maint.example.test"}, otherHostKey(t)),
		"a revoked key":      "@revoked " + line,
		"not a key":          "maint.example.test ssh-ed25519",
		"a list":             []string{line},
	} {
		id := f.sshEntry("kh-bad")
		settings, _ := json.Marshal(map[string]any{"host-key": bad})
		f.exec(`UPDATE pam_entries SET settings = $2::jsonb, name = $3 WHERE id = $1`, id, string(settings), name+f.suffix)
		if f.browserConnects(f.operator, id) {
			t.Errorf("the terminal connected with %s pinned", name)
		}
	}
}

// guacd checks a target against the host-key parameter alone, so a pin written
// as ssh_host_key has to reach it in that form, under the address it dials.
func TestABrokeredSessionIsGivenTheEntrysHostKeyPin(t *testing.T) {
	f := newCommandFixture(t)
	pin, _, _, _, err := ssh.ParseAuthorizedKey([]byte(f.target.HostKey))
	if err != nil {
		t.Fatal(err)
	}
	entry := f.sshEntry("guac-pin")
	connect := func() (int, map[string]interface{}) {
		return f.call(f.operator, http.MethodPost, "/pam/entries/"+entry+"/connect", "{}")
	}
	params := func() map[string]string {
		t.Helper()
		code, body := connect()
		if code != http.StatusOK {
			t.Fatalf("connect: %d %v", code, body)
		}
		f.broker.mu.Lock()
		defer f.broker.mu.Unlock()
		return f.broker.conns[body["connection_id"].(string)].Params
	}
	p := params()
	want := knownhosts.Line([]string{knownhosts.Normalize(f.target.Addr)}, pin)
	if p["host-key"] != want {
		t.Errorf("host-key is %q, want %q", p["host-key"], want)
	}
	// ssh_host_key is the pin where an entry has both, as for the terminal.
	other := knownhosts.Line([]string{"maint.example.test"}, otherHostKey(t))
	f.exec(`UPDATE pam_entries SET settings = settings || jsonb_build_object('host-key', $2::text) WHERE id = $1`, entry, other)
	if got := params()["host-key"]; got != want {
		t.Errorf("with both set, host-key is %q", got)
	}
	// A known_hosts line alone reaches guacd as it was written.
	f.exec(`UPDATE pam_entries SET settings = jsonb_build_object('host-key', $2::text) WHERE id = $1`, entry, other)
	if got := params()["host-key"]; got != other {
		t.Errorf("a known_hosts line became %q", got)
	}
	for name, settings := range map[string]string{
		"not a key": `{"ssh_host_key":"not a key"}`,
		"not text":  `{"ssh_host_key":["a"]}`,
	} {
		f.exec(`UPDATE pam_entries SET settings = $2::jsonb WHERE id = $1`, entry, settings)
		if code, body := connect(); code != http.StatusConflict || body["code"] != "host_key_unusable" || body["connect_url"] != nil {
			t.Errorf("a pin that is %s: %d %v, want a refusal", name, code, body)
		}
	}
}

// PAM_SSH_REQUIRE_HOST_KEY holds for a session guacd opens itself too.
func TestABrokeredSessionWithoutARequiredPinIsRefused(t *testing.T) {
	f := newCommandFixture(t)
	entry := f.sshEntry("guac-required-pin")
	connect := func() (int, map[string]interface{}) {
		return f.call(f.operator, http.MethodPost, "/pam/entries/"+entry+"/connect", "{}")
	}
	if code, body := connect(); code != http.StatusOK {
		t.Fatalf("a pinned entry: %d %v", code, body)
	}
	for name, settings := range map[string]string{
		"none":          `{}`,
		"empty":         `{"ssh_host_key":" ","host-key":""}`,
		"a revoked key": `{"host-key":"@revoked maint.example.test ` + strings.TrimSpace(f.target.HostKey) + `"}`,
	} {
		f.exec(`UPDATE pam_entries SET settings = $2::jsonb WHERE id = $1`, entry, settings)
		if code, body := connect(); code != http.StatusConflict || body["connect_url"] != nil {
			t.Errorf("pin %s, one required: %d %v, want a refusal", name, code, body)
		}
	}
	f.exec(`UPDATE pam_entries SET settings = '{}' WHERE id = $1`, entry)
	f.svc.config.PAMSSHRequireHostKey = false
	if code, body := connect(); code != http.StatusOK {
		t.Errorf("no pin and none required: %d %v", code, body)
	}
}

func otherHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// browserConnects reports whether the browser terminal opens for the entry.
func (f *commandFixture) browserConnects(userID, entryID string) bool {
	f.t.Helper()
	srv := httptest.NewServer(f.router(userID))
	defer srv.Close()
	ws, _, err := websocket.DefaultDialer.Dial(
		"ws"+strings.TrimPrefix(srv.URL, "http")+"/pam/entries/"+entryID+"/ws?proto=ssh", nil)
	if err != nil {
		return false
	}
	_ = ws.Close()
	return true
}
