package userclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// fakeServer is an OpenIDX server as far as the command sees one.
type fakeServer struct {
	*httptest.Server
	t  *testing.T
	mu sync.Mutex

	// What a test makes the server do wrong.
	issuer, revocationEndpoint string
	state, nonce               string
	idIssuer                   string
	refreshStatus              int
	refreshReason              string
	revokeStatus               int
	sshRefusal                 string
	needsApproval              bool
	onCertRequest              func()
	entries                    []sshEntry

	challenge, redirect, sentNonce string
	access, refresh                string
	generation, refreshes          int
	revoked                        []string
	certRequests                   []map[string]any
	ca                             ssh.Signer // signs the certificates
	created                        map[string]any
}

func newFakeServer(t *testing.T) *fakeServer {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	ca, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{t: t, ca: ca, entries: []sshEntry{{ID: "e1", Name: "Build box", Hostname: "build.example.com", Port: 2222, Username: "deploy"}}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func or(v, fallback string) string {
	if v != "" {
		return v
	}
	return fallback
}

func (f *fakeServer) tokens(w http.ResponseWriter, idToken bool) {
	f.generation++
	f.access = fmt.Sprintf("access-secret-%d", f.generation)
	f.refresh = fmt.Sprintf("refresh-secret-%d", f.generation)
	out := map[string]any{"access_token": f.access, "refresh_token": f.refresh, "expires_in": 3600}
	if idToken {
		claims, _ := json.Marshal(map[string]any{
			"iss": or(f.idIssuer, f.URL), "aud": ClientID, "nonce": or(f.nonce, f.sentNonce),
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		out["id_token"] = "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
	}
	writeJSON(w, http.StatusOK, out)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeServer) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	bearer := r.Header.Get("Authorization") == "Bearer "+f.access
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		writeJSON(w, 200, map[string]string{
			"issuer":                 or(f.issuer, f.URL),
			"authorization_endpoint": f.URL + "/oauth/authorize",
			"token_endpoint":         f.URL + "/oauth/token",
			"userinfo_endpoint":      f.URL + "/oauth/userinfo",
			"revocation_endpoint":    or(f.revocationEndpoint, f.URL+"/oauth/revoke"),
		})
	case "/oauth/authorize":
		q := r.URL.Query()
		if q.Get("client_id") != ClientID || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" {
			f.t.Errorf("authorize request: %v", q)
		}
		f.challenge, f.sentNonce, f.redirect = q.Get("code_challenge"), q.Get("nonce"), q.Get("redirect_uri")
		back := url.Values{"code": {"the-code"}, "state": {or(f.state, q.Get("state"))}}
		http.Redirect(w, r, f.redirect+"?"+back.Encode(), http.StatusFound)
	case "/oauth/token":
		switch r.PostFormValue("grant_type") {
		case "authorization_code":
			sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge || r.PostFormValue("redirect_uri") != f.redirect {
				writeJSON(w, 400, map[string]string{"error": "invalid_grant"})
				return
			}
			f.tokens(w, true)
		case "refresh_token":
			f.refreshes++
			if f.refreshStatus != 0 {
				writeJSON(w, f.refreshStatus, map[string]string{"error": "invalid_grant", "error_description": or(f.refreshReason, "session_revoked")})
				return
			}
			if r.PostFormValue("refresh_token") != f.refresh {
				writeJSON(w, 400, map[string]string{"error": "invalid_grant", "error_description": "reuse"})
				return
			}
			f.tokens(w, false)
		}
	case "/oauth/revoke":
		f.revoked = append(f.revoked, r.PostFormValue("token"))
		w.WriteHeader(max(f.revokeStatus, 200))
	case "/oauth/userinfo":
		if !bearer {
			w.WriteHeader(401)
			return
		}
		writeJSON(w, 200, map[string]string{"sub": "u1", "preferred_username": "ada\x1b[2J"})
	case "/api/v1/identity/portal/applications":
		writeJSON(w, 200, map[string]any{"applications": []Application{{ID: "a1", Name: "Wiki"}}})
	case "/api/v1/governance/requests":
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&f.created)
			writeJSON(w, 201, AccessRequest{ID: "r2", Status: "pending"})
			return
		}
		if r.URL.Query().Get("requester_id") != "me" {
			f.t.Errorf("requests listed for %q", r.URL.RawQuery)
		}
		writeJSON(w, 200, map[string]any{"requests": []AccessRequest{{ID: "r1", Status: "pending"}}})
	case "/api/v1/access/pam/entries":
		writeJSON(w, 200, map[string]any{"entries": f.entries})
	case "/api/v1/access/pam/connect/ssh":
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		f.certRequests = append(f.certRequests, in)
		if f.onCertRequest != nil {
			f.onCertRequest()
		}
		if f.needsApproval {
			writeJSON(w, 403, map[string]any{"error": "certificate requires approval", "approval_required": true, "entry_id": "e1"})
			return
		}
		if f.sshRefusal != "" {
			writeJSON(w, 403, map[string]string{"error": "server wording", "code": f.sshRefusal})
			return
		}
		writeJSON(w, 200, map[string]string{"certificate": signCert(f.t, f.ca, fmt.Sprint(in["public_key"]))})
	default:
		w.WriteHeader(404)
	}
}

func signCert(t *testing.T, ca ssh.Signer, authorized string) string {
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	if err != nil {
		t.Errorf("public key: %v", err)
		return ""
	}
	cert := &ssh.Certificate{Key: public, CertType: ssh.UserCert, ValidPrincipals: []string{"deploy"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Errorf("sign: %v", err)
	}
	return string(ssh.MarshalAuthorizedKey(cert))
}

// testClient signs in with a "browser" that follows the server's redirect.
func testClient(t *testing.T) (*Client, *bytes.Buffer) {
	notices := &bytes.Buffer{}
	c := New(Store{Dir: filepath.Join(t.TempDir(), "openidx")}, notices)
	c.OpenBrowser = func(address string) error {
		resp, err := http.Get(address) // #nosec -- the test's own server
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	return c, notices
}

func signedIn(t *testing.T) (*fakeServer, *Client, *bytes.Buffer) {
	f := newFakeServer(t)
	c, notices := testClient(t)
	if err := c.Login(context.Background(), LoginOptions{Server: f.URL}); err != nil {
		t.Fatalf("login: %v", err)
	}
	return f, c, notices
}

func expire(t *testing.T, c *Client) {
	s, err := c.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	s.ExpiresAt = time.Now().Add(-time.Minute)
	if err := c.Store.Save(s); err != nil {
		t.Fatal(err)
	}
}

func TestLoginStoresPrivatelyAndPrintsNoToken(t *testing.T) {
	f, c, notices := signedIn(t)
	if !strings.HasPrefix(f.redirect, "http://127.0.0.1:") || !strings.HasSuffix(f.redirect, "/callback") {
		t.Errorf("redirect = %q", f.redirect)
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{c.Store.Dir: 0o700, c.Store.path(): 0o600} {
			info, err := os.Stat(path)
			if err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %v %v, want %o", path, info.Mode().Perm(), err, want)
			}
		}
	}
	if strings.Contains(notices.String(), "secret-") {
		t.Errorf("a token was printed: %s", notices)
	}
	id, err := c.WhoAmI(context.Background())
	if err != nil || id.Subject != "u1" || id.Server != f.URL {
		t.Fatalf("whoami: %+v %v", id, err)
	}
	if Printable(id.Username) != "ada[2J" {
		t.Errorf("control characters survive: %q", Printable(id.Username))
	}

	// A file others can read is not used.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(c.Store.path(), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := c.WhoAmI(context.Background()); err == nil || !strings.Contains(err.Error(), "0600") {
			t.Errorf("a readable credentials file: %v", err)
		}
	}
}

func TestLoginIsRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		wrong func(*fakeServer)
		want  string
	}{
		"wrong state":                 {func(f *fakeServer) { f.state = "somebody-elses" }, "wrong state"},
		"wrong nonce":                 {func(f *fakeServer) { f.nonce = "somebody-elses" }, "wrong nonce"},
		"wrong issuer in discovery":   {func(f *fakeServer) { f.issuer = "https://other.example.com" }, "wrong issuer"},
		"wrong issuer in ID token":    {func(f *fakeServer) { f.idIssuer = "https://other.example.com" }, "wrong issuer"},
		"an endpoint on another host": {func(f *fakeServer) { f.revocationEndpoint = "https://other.example.com/oauth/revoke" }, "wrong issuer"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t)
			tc.wrong(f)
			c, _ := testClient(t)
			err := c.Login(context.Background(), LoginOptions{Server: f.URL})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("login: %v, want %q", err, tc.want)
			}
			if _, err := c.Store.Load(); !errors.Is(err, ErrNotSignedIn) {
				t.Errorf("something was stored: %v", err)
			}
		})
	}
}

func TestServerAddressMustBeHTTPSExceptLoopback(t *testing.T) {
	for address, ok := range map[string]bool{
		"https://openidx.example.com":       true,
		"http://localhost:8006":             true,
		"http://127.0.0.1:8006":             true,
		"http://[::1]:8006":                 true,
		"http://openidx.example.com":        false,
		"http://localhost.example.com":      false,
		"https://user@openidx.example.com":  false,
		"https://openidx.example.com/?a=b":  false,
		"openidx.example.com":               false,
		"file:///etc/passwd":                false,
		"http://127.0.0.1.example.com:8006": false,
	} {
		if _, err := serverURL(address); (err == nil) != ok {
			t.Errorf("serverURL(%q) = %v, want accepted=%v", address, err, ok)
		}
	}
}

func TestRefreshRotatesOnceForAllWhoWait(t *testing.T) {
	f, c, _ := signedIn(t)
	expire(t, c)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A second process has its own client on the same store.
			if _, err := New(c.Store, io.Discard).Applications(context.Background()); err != nil {
				t.Errorf("apps: %v", err)
			}
		}()
	}
	wg.Wait()
	s, err := c.Store.Load()
	if err != nil || f.refreshes != 1 || s.RefreshToken != "refresh-secret-2" {
		t.Fatalf("refreshes = %d, stored %v %v", f.refreshes, s, err)
	}
}

func TestRefreshedWhenTheServerRefusesTheAccessToken(t *testing.T) {
	f, c, _ := signedIn(t)
	f.access = "revoked-elsewhere"
	if _, err := c.WhoAmI(context.Background()); err != nil || f.refreshes != 1 {
		t.Fatalf("whoami after a 401: %v, refreshes %d", err, f.refreshes)
	}
}

func TestRefusedRefresh(t *testing.T) {
	f, c, _ := signedIn(t)
	expire(t, c)

	// A server that cannot answer says nothing about the token: it is kept.
	f.refreshStatus = 503
	if _, err := c.WhoAmI(context.Background()); err == nil || errors.Is(err, ErrNotSignedIn) {
		t.Fatalf("503: %v", err)
	}
	if _, err := c.Store.Load(); err != nil {
		t.Fatalf("the sign-in was dropped on a 503: %v", err)
	}

	// Refused for where it was asked from: the token is kept.
	f.refreshStatus, f.refreshReason = 400, "session_address_changed"
	if _, err := c.WhoAmI(context.Background()); err == nil {
		t.Fatal("accepted")
	}
	if _, err := c.Store.Load(); err != nil {
		t.Fatalf("the sign-in was dropped for an address refusal: %v", err)
	}

	f.refreshStatus, f.refreshReason = 400, ""
	_, err := c.WhoAmI(context.Background())
	if !errors.Is(err, ErrNotSignedIn) || strings.Contains(err.Error(), "secret-") {
		t.Fatalf("refused refresh: %v", err)
	}
	if _, err := c.Store.Load(); !errors.Is(err, ErrNotSignedIn) {
		t.Errorf("the refused tokens stay on disk: %v", err)
	}
}

func TestLogout(t *testing.T) {
	for name, status := range map[string]int{"revoked": 200, "the server cannot revoke": 503} {
		t.Run(name, func(t *testing.T) {
			f, c, _ := signedIn(t)
			f.revokeStatus = status
			err := c.Logout(context.Background())
			if (err == nil) != (status == 200) {
				t.Fatalf("logout: %v", err)
			}
			if got := strings.Join(f.revoked, ","); got != "refresh-secret-1,access-secret-1" {
				t.Errorf("revoked %q", got)
			}
			if _, err := c.Store.Load(); !errors.Is(err, ErrNotSignedIn) {
				t.Errorf("tokens left on disk: %v", err)
			}
			if err := c.Logout(context.Background()); !errors.Is(err, ErrNotSignedIn) {
				t.Errorf("logout when signed out: %v", err)
			}
		})
	}
}

func TestAppsAndRequests(t *testing.T) {
	f, c, _ := signedIn(t)
	ctx := context.Background()
	apps, err := c.Applications(ctx)
	if err != nil || len(apps) != 1 || apps[0].Name != "Wiki" {
		t.Fatalf("apps: %v %v", apps, err)
	}
	list, err := c.Requests(ctx)
	if err != nil || len(list) != 1 || list[0].ID != "r1" {
		t.Fatalf("requests: %v %v", list, err)
	}
	r, err := c.CreateRequest(ctx, NewAccessRequest{ResourceType: "role", ResourceName: "auditor", Duration: "4h"})
	if err != nil || r.ID != "r2" || f.created["resource_type"] != "role" || f.created["duration"] != "4h" {
		t.Fatalf("create: %+v %v, sent %v", r, err, f.created)
	}
}

// fakeSSH writes a program that records its arguments and checks that the key
// and certificate are there while it runs.
func fakeSSH(t *testing.T, status int) (binary, record string) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake ssh is a shell script")
	}
	dir := t.TempDir()
	binary, record = filepath.Join(dir, "ssh"), filepath.Join(dir, "args")
	script := fmt.Sprintf("#!/bin/sh\nfor a in \"$@\"; do printf '%%s\\n' \"$a\"; done > %q\n"+
		"ls -l \"$2\" \"$2-cert.pub\" | cut -c1-10 >> %q\nexit %d\n", record, record, status)
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil { // #nosec G306 -- a test program
		t.Fatal(err)
	}
	return binary, record
}

func TestSSH(t *testing.T) {
	f, c, notices := signedIn(t)
	binary, record := fakeSSH(t, 7)
	err := c.SSH(context.Background(), SSHOptions{Target: "build box", Binary: binary, TTLMinutes: 5, Command: []string{"uptime"}})
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 7 {
		t.Fatalf("ssh: %v, want ssh's own status 7", err)
	}
	raw, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(strings.TrimSpace(string(raw)), "\n")
	keyFile := got[1]
	want := []string{"-i", keyFile, "-o", "IdentitiesOnly=yes", "-l", "deploy", "-p", "2222", "--", "build.example.com", "uptime",
		"-rw-------", "-rw-------"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("ssh got %q, want %q", got, want)
	}
	if _, err := os.Stat(filepath.Dir(keyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the key's directory is left behind: %v", err)
	}
	if req := f.certRequests[0]; req["host"] != "build.example.com" || req["principal"] != "deploy" || req["ttl_minutes"] != float64(5) ||
		strings.Contains(fmt.Sprint(req), "PRIVATE") {
		t.Errorf("certificate request: %v", req)
	}
	if strings.Contains(notices.String(), "secret-") {
		t.Errorf("a token was printed: %s", notices)
	}
}

// The system's own ssh signs in with the certificate, on a server that knows
// the CA and no key, and is refused where the CA is another one.
func TestSystemSSHUsesTheCertificate(t *testing.T) {
	system, err := exec.LookPath("ssh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs the system's ssh")
	}
	f, c, _ := signedIn(t)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	other, err := ssh.NewSignerFromKey(otherKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, trusted := range map[string]ssh.PublicKey{"the CA": f.ca.PublicKey(), "another CA": other.PublicKey()} {
		t.Run(name, func(t *testing.T) {
			host := sshHost(t, trusted)
			f.entries = []sshEntry{{ID: "e1", Name: "box", Hostname: "127.0.0.1", Port: host.port, Username: "deploy"}}
			// The person's ssh configuration stands in for itself: this one
			// knows the host's key and offers nothing of the machine's.
			dir := t.TempDir()
			config, known, binary := filepath.Join(dir, "config"), filepath.Join(dir, "known"), filepath.Join(dir, "ssh")
			for path, text := range map[string]string{
				known:  fmt.Sprintf("[127.0.0.1]:%d %s", host.port, ssh.MarshalAuthorizedKey(host.key)),
				config: "BatchMode yes\nStrictHostKeyChecking yes\nGlobalKnownHostsFile /dev/null\nUserKnownHostsFile " + known + "\n",
				binary: fmt.Sprintf("#!/bin/sh\nexec %q -F %q \"$@\"\n", system, config),
			} {
				if err := os.WriteFile(path, []byte(text), 0o700); err != nil { // #nosec G306 -- a test program
					t.Fatal(err)
				}
			}
			var out, said bytes.Buffer
			err := c.SSH(context.Background(), SSHOptions{Target: "e1", Binary: binary, Command: []string{"uptime"}, Stdout: &out, Stderr: &said})
			if name == "the CA" {
				if err != nil || out.String() != "ran uptime" {
					t.Fatalf("ssh: %v, output %q, %s", err, out.String(), said.String())
				}
				return
			}
			if err == nil || !strings.Contains(said.String(), "Permission denied") {
				t.Fatalf("a host that trusts another CA: %v, %s", err, said.String())
			}
		})
	}
}

type testSSHHost struct {
	port int
	key  ssh.PublicKey
}

// sshHost is an SSH server that accepts only certificates of ca and answers
// any command with its text.
func sshHost(t *testing.T, ca ssh.PublicKey) testSSHHost {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	hostKey, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), ca.Marshal()) }}
	conf := &ssh.ServerConfig{PublicKeyCallback: checker.Authenticate}
	conf.AddHostKey(hostKey)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		raw, err := listener.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		_, channels, requests, err := ssh.NewServerConn(raw, conf)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(requests)
		for offered := range channels {
			channel, sent, err := offered.Accept()
			if err != nil {
				return
			}
			for r := range sent {
				_ = r.Reply(r.Type == "exec", nil)
				if r.Type != "exec" {
					continue
				}
				var command struct{ Text string }
				_ = ssh.Unmarshal(r.Payload, &command)
				_, _ = io.WriteString(channel, "ran "+command.Text)
				_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = channel.Close()
			}
		}
	}()
	return testSSHHost{port: listener.Addr().(*net.TCPAddr).Port, key: hostKey.PublicKey()}
}

func TestSSHRefusesWhatWouldBecomeAnOption(t *testing.T) {
	binary, record := fakeSSH(t, 0)
	for name, tc := range map[string]struct {
		opts  SSHOptions
		entry *sshEntry
	}{
		"an option as the target":          {opts: SSHOptions{Target: "-oProxyCommand=touch x"}},
		"an option as the host":            {opts: SSHOptions{Target: "deploy@-oProxyCommand=id"}},
		"a shell in the host":              {opts: SSHOptions{Target: "deploy@host;id"}},
		"a shell in the host with -l":      {opts: SSHOptions{Target: "$(id)", Login: "deploy"}},
		"an option as the login":           {opts: SSHOptions{Target: "-oProxyCommand=id@host.example.com"}},
		"an option as the login, flag":     {opts: SSHOptions{Target: "host.example.com", Login: "-oProxyCommand=id"}},
		"an option as the command":         {opts: SSHOptions{Target: "e1", Command: []string{"-oProxyCommand=id"}}},
		"a port out of range":              {opts: SSHOptions{Target: "e1", Port: 70000}},
		"a hostile host from the server":   {opts: SSHOptions{Target: "x"}, entry: &sshEntry{Name: "x", Hostname: "-oProxyCommand=id", Username: "deploy"}},
		"a hostile login from the server":  {opts: SSHOptions{Target: "x"}, entry: &sshEntry{Name: "x", Hostname: "h.example.com", Username: "a b"}},
		"a host that is no entry, unnamed": {opts: SSHOptions{Target: "other.example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			f, c, _ := signedIn(t)
			if tc.entry != nil {
				f.entries = []sshEntry{*tc.entry}
			}
			tc.opts.Binary = binary
			if err := c.SSH(context.Background(), tc.opts); err == nil {
				t.Fatal("accepted")
			}
			if len(f.certRequests) != 0 {
				t.Errorf("a certificate was asked for: %v", f.certRequests)
			}
			if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
				t.Error("ssh was run")
			}
		})
	}
}

func TestSSHSaysRefusalsInPlainWords(t *testing.T) {
	binary, record := fakeSSH(t, 0)
	for code, want := range map[string]string{
		"command_rules_need_broker":   "which commands may run",
		"recorded_entry_needs_broker": "recorded",
		"ssh_target_not_granted":      "no connect access",
		"something_new":               "server wording",
	} {
		f, c, _ := signedIn(t)
		f.sshRefusal = code
		err := c.SSH(context.Background(), SSHOptions{Target: "e1", Binary: binary})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", code, err, want)
		}
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Error("ssh was run without a certificate")
	}
}

// The approval a connection spends is asked for on the entry; a pam_entry
// request is refused to a person who can already connect.
func TestSSHSaysWhereToAskForApproval(t *testing.T) {
	binary, record := fakeSSH(t, 0)
	f, c, _ := signedIn(t)
	f.needsApproval = true
	err := c.SSH(context.Background(), SSHOptions{Target: "e1", Binary: binary})
	if err == nil || !strings.Contains(err.Error(), "'Request access'") || strings.Contains(err.Error(), "requests create") {
		t.Errorf("approval: %v", err)
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Error("ssh was run without a certificate")
	}
}

// Stopped while the certificate is being asked for: the key is on disk then.
func TestSSHStoppedBeforeItRunsLeavesNoKey(t *testing.T) {
	binary, record := fakeSSH(t, 0) // skips on Windows
	temp := t.TempDir()
	t.Setenv("TMPDIR", temp)
	f, c, _ := signedIn(t)
	onDisk := make(chan int, 1)
	f.onCertRequest = func() {
		found, _ := filepath.Glob(filepath.Join(temp, "openidx-ssh-*", "id"))
		onDisk <- len(found)
		self, _ := os.FindProcess(os.Getpid())
		if err := self.Signal(syscall.SIGTERM); err != nil {
			t.Errorf("signal: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := c.SSH(context.Background(), SSHOptions{Target: "e1", Binary: binary}); !errors.Is(err, context.Canceled) {
		t.Errorf("ssh: %v, want it stopped", err)
	}
	keys := <-onDisk
	if left, _ := os.ReadDir(temp); keys != 1 || len(left) != 0 {
		t.Errorf("%d key(s) during the request, left behind: %v", keys, left)
	}
	if _, err := os.Stat(record); !errors.Is(err, os.ErrNotExist) {
		t.Error("ssh was run after the signal")
	}
}

func TestSSHEntryChoice(t *testing.T) {
	entries := []sshEntry{
		{ID: "1", Name: "web", Hostname: "h.example.com", Username: "a"},
		{ID: "2", Name: "db", Hostname: "h.example.com", Username: "b"},
	}
	if d, err := pick(entries, "H.example.com.", "b"); err != nil || d.login != "b" {
		t.Errorf("by host and login: %+v %v", d, err)
	}
	if _, err := pick(entries, "h.example.com", ""); err == nil || !strings.Contains(err.Error(), "several entries") {
		t.Errorf("an ambiguous host: %v", err)
	}
	if d, err := pick(entries, "2", ""); err != nil || d.login != "b" {
		t.Errorf("by id: %+v %v", d, err)
	}
}
