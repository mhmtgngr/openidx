package access

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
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
