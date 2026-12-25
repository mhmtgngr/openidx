package access

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"
	"golang.org/x/crypto/ssh"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/wsticket"
)

// TestBuildSSHClientConfigPassword: a non-key secret becomes a password auth
// method under the resolved username.
func TestBuildSSHClientConfigPassword(t *testing.T) {
	cfg, err := buildSSHClientConfig("alice", "password", []byte("s3cret"), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.User != "alice" {
		t.Errorf("user = %q, want alice", cfg.User)
	}
	if len(cfg.Auth) != 1 {
		t.Fatalf("expected exactly one auth method, got %d", len(cfg.Auth))
	}
	if cfg.HostKeyCallback == nil {
		t.Error("HostKeyCallback must be set")
	}
}

// TestBuildSSHClientConfigKey: an 'ssh_key' secret is parsed as a private key.
func TestBuildSSHClientConfigKey(t *testing.T) {
	// A throwaway ed25519 key in OpenSSH PEM form would be ideal, but generating
	// one here keeps the test hermetic: use a known-good test key.
	// Instead, assert that a bad key is rejected (the parse path is exercised).
	_, err := buildSSHClientConfig("root", "ssh_key", []byte("not-a-key"), "")
	if err == nil {
		t.Fatal("expected an error parsing an invalid private key")
	}
	if !strings.Contains(err.Error(), "private key") {
		t.Errorf("error = %q, want it to mention private key", err.Error())
	}
}

// TestBuildSSHClientConfigNoCredential: no credential is a hard error (the relay
// must never attempt an unauthenticated SSH connection).
func TestBuildSSHClientConfigNoCredential(t *testing.T) {
	if _, err := buildSSHClientConfig("root", "password", nil, ""); err == nil {
		t.Fatal("expected an error when no credential is provided")
	}
}

// TestSSHConfigIsInteractiveShellCapable is a lightweight guard that the config
// requests a real auth method (not an empty set that some servers accept).
func TestSSHConfigAuthNonEmpty(t *testing.T) {
	cfg, _ := buildSSHClientConfig("root", "password", []byte("x"), "")
	var _ ssh.AuthMethod = cfg.Auth[0] // compile-time: it's a real AuthMethod
	if cfg.Timeout == 0 {
		t.Error("dial timeout must be set so a dead target fails fast")
	}
}

func TestAWebSocketHandshakeIsAuthenticatedByItsTicket(t *testing.T) {
	gin.SetMode(gin.TestMode)
	m := miniredis.RunT(t)
	rdb := goredis.NewClient(&goredis.Options{Addr: m.Addr()})
	defer rdb.Close()
	s := &Service{redis: &database.RedisClient{Client: rdb}}
	const path = "/api/v1/access/pam/entries/x/ws"
	issue := func() string {
		ticket, err := wsticket.Issue(context.Background(), rdb, "abc123", path)
		if err != nil {
			t.Fatal(err)
		}
		return "ticket." + ticket
	}
	// run answers what the bearer middleware behind it would see.
	run := func(path, upgrade, auth, proto string) (seen, selected string, code int) {
		r := gin.New()
		r.Use(s.redeemWebSocketTicket)
		r.GET("/*any", func(c *gin.Context) {
			seen, selected = c.GetHeader("Authorization"), wsUpgradeHeader(c).Get("Sec-WebSocket-Protocol")
			c.Status(http.StatusNoContent)
		})
		req := httptest.NewRequest(http.MethodGet, path, nil)
		for name, v := range map[string]string{"Upgrade": upgrade, "Authorization": auth, "Sec-WebSocket-Protocol": proto} {
			if v != "" {
				req.Header.Set(name, v)
			}
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return seen, selected, w.Code
	}

	ticket := issue()
	if auth, sub, _ := run(path, "websocket", "", ticket); auth != "Bearer abc123" || sub != ticket {
		t.Errorf("a ticket: auth=%q subprotocol=%q", auth, sub)
	}
	if auth, _, code := run(path, "websocket", "", ticket); auth != "" || code != http.StatusUnauthorized {
		t.Errorf("a used ticket: auth=%q %d", auth, code)
	}
	if auth, _, code := run("/api/v1/access/pam/entries/y/ws", "websocket", "", issue()); auth != "" || code != http.StatusUnauthorized {
		t.Errorf("a ticket at another path: auth=%q %d", auth, code)
	}
	if auth, _, _ := run(path, "", "", issue()); auth != "" {
		t.Errorf("a request that is no handshake got %q", auth)
	}
	if auth, _, _ := run(path, "websocket", "Bearer real", issue()); auth != "Bearer real" {
		t.Errorf("an Authorization header was replaced: %q", auth)
	}
	// The token itself is no longer accepted in the handshake.
	for _, proto := range []string{"bearer.abc123", "access_token_abc123", "chat"} {
		if auth, _, _ := run(path, "websocket", "", proto); auth != "" {
			t.Errorf("%s authenticated the handshake: %q", proto, auth)
		}
	}
	m.Close()
	if _, _, code := run(path, "websocket", "", "ticket.x"); code != http.StatusServiceUnavailable {
		t.Errorf("without Redis: %d", code)
	}
}

// TestSSHHostKeyPinIsEnforcedWhenPresent is the fix for the one genuine finding
// in docs/evidence/codeql-triage.md — go/insecure-hostkeycallback at 8.2.
//
// The relay used ssh.InsecureIgnoreHostKey() unconditionally, under a comment
// saying per-entry pinning was a follow-up. So a PAM entry could carry a host
// key and nothing would look at it: the shape this whole programme exists to
// remove, and worse than no pin, because someone would believe in it.
//
// The assertions are behavioural: the callback is invoked with a key and has to
// accept the pinned one and reject any other.
func TestSSHHostKeyPinIsEnforcedWhenPresent(t *testing.T) {
	pinned, pinnedLine := testHostKey(t)
	other, _ := testHostKey(t)
	addr := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 7), Port: 22}

	cfg, err := buildSSHClientConfig("root", "password", []byte("x"), pinnedLine)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := cfg.HostKeyCallback("host:22", addr, pinned); err != nil {
		t.Errorf("the pinned host key was rejected: %v", err)
	}
	if err := cfg.HostKeyCallback("host:22", addr, other); err == nil {
		t.Error("a DIFFERENT host key was accepted while the entry pinned one — " +
			"the pin is displayed and not enforced, which is worse than no pin")
	}
}

// TestSSHHostKeyPinUnparsableIsRefused: a stored pin that cannot be parsed must
// fail the connection, never fall back to accepting anything. Falling back is
// how a pin silently stops being a pin.
func TestSSHHostKeyPinUnparsableIsRefused(t *testing.T) {
	_, err := buildSSHClientConfig("root", "password", []byte("x"), "ssh-ed25519 not-base64")
	if err == nil {
		t.Fatal("an unparsable pinned host key did not fail the connection")
	}
	if !strings.Contains(err.Error(), "host key") {
		t.Errorf("error = %q, want it to name the host key", err.Error())
	}
}

// TestSSHHostKeyAbsentKeepsConnecting: an entry with no pin behaves as before.
// Refusing here would break every existing entry, which is a product decision
// the operator makes with PAM_SSH_REQUIRE_HOST_KEY, not one this function takes.
func TestSSHHostKeyAbsentKeepsConnecting(t *testing.T) {
	cfg, err := buildSSHClientConfig("root", "password", []byte("x"), "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	any, _ := testHostKey(t)
	if err := cfg.HostKeyCallback("host:22", &net.TCPAddr{}, any); err != nil {
		t.Errorf("an unpinned entry refused a host key: %v", err)
	}
}

// TestPamEntrySSHHostKeyReadsSettings covers the plumbing: the pin lives in the
// entry's free-form settings bag, so it needs no migration.
func TestPamEntrySSHHostKeyReadsSettings(t *testing.T) {
	_, line := testHostKey(t)
	cases := []struct {
		name     string
		settings map[string]interface{}
		want     string
	}{
		{"nil settings", nil, ""},
		{"absent", map[string]interface{}{"other": 1}, ""},
		{"wrong type", map[string]interface{}{"ssh_host_key": 42}, ""},
		{"whitespace only", map[string]interface{}{"ssh_host_key": "   "}, ""},
		{"present", map[string]interface{}{"ssh_host_key": "  " + line + "  "}, line},
	}
	for _, tc := range cases {
		if got := pamEntrySSHHostKey(tc.settings); got != tc.want {
			t.Errorf("%s: pamEntrySSHHostKey() = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// testHostKey returns a fresh ed25519 host key and its authorized_keys line.
func testHostKey(t *testing.T) (ssh.PublicKey, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("wrap key: %v", err)
	}
	return sshPub, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}
