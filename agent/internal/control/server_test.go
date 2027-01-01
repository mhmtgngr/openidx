package control

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/desktoppam"
	"github.com/openidx/openidx/agent/internal/sso"
)

// fakeBackend implements the backend seam so the HTTP layer can be exercised
// without a live OpenIDX server.
type fakeBackend struct {
	loginTokens  *sso.Tokens
	loginErr     error
	loginAgentID string
	loginCalled  bool
	entries      []desktoppam.Entry
	listErr      error
	connectURL   string
	connectErr   error
	requestErr   error

	requestedEntry  string
	requestedReason string

	pushErr         error
	pushSecret      string
	pushUserID      string
	pushServerURL   string
	pushTicket      string
	pushDeviceToken string
	pushPlatform    string

	enrollErr       error
	enrollCalled    bool
	enrollServerURL string
}

func (f *fakeBackend) Login(ctx context.Context, serverURL, agentID string) (*sso.Tokens, error) {
	f.loginCalled = true
	f.loginAgentID = agentID
	if f.loginErr != nil {
		return nil, f.loginErr
	}
	return f.loginTokens, nil
}
func (f *fakeBackend) Enroll(logger *zap.Logger, serverURL, token, configDir string) (string, string, string, error) {
	f.enrollCalled = true
	f.enrollServerURL = serverURL
	if f.enrollErr != nil {
		return "", "", "", f.enrollErr
	}
	return "agent-1", "device-1", "", nil
}
func (f *fakeBackend) PamList(ctx context.Context, serverURL, token string) ([]desktoppam.Entry, error) {
	return f.entries, f.listErr
}
func (f *fakeBackend) PamConnect(ctx context.Context, serverURL, token, entryID string) (string, error) {
	return f.connectURL, f.connectErr
}
func (f *fakeBackend) PamRequest(ctx context.Context, serverURL, token, entryID, reason string) error {
	f.requestedEntry = entryID
	f.requestedReason = reason
	return f.requestErr
}
func (f *fakeBackend) CompletePushEnroll(serverURL, path, ticket, deviceToken, platform, deviceName string, insecure bool) (string, string, error) {
	f.pushServerURL = serverURL
	f.pushTicket = ticket
	f.pushDeviceToken = deviceToken
	f.pushPlatform = platform
	return f.pushSecret, f.pushUserID, f.pushErr
}

// fakeDialer implements zitiDialer.
type fakeDialer struct{ closed bool }

func (d *fakeDialer) Bridge(service string) (string, func(), error) {
	return "127.0.0.1:65000", func() {}, nil
}
func (d *fakeDialer) Close() { d.closed = true }

// newTestEngine builds an Engine wired to a fake backend over a temp config dir.
func newTestEngine(t *testing.T, be backend) *Engine {
	t.Helper()
	dir := t.TempDir()
	e := &Engine{
		configDir:    dir,
		serverURL:    "https://openidx.test",
		logger:       zap.NewNop(),
		be:           be,
		newDialer:    func(string) (zitiDialer, error) { return &fakeDialer{}, nil },
		loginTimeout: time.Second,
		bridges:      map[string]*bridge{},
	}
	return e
}

// startTestServer starts a control Server on its platform listener and returns
// an http.Client that reaches it plus a shutdown func. On UDS the client dials
// the socket; on Windows it dials the loopback and sets the bearer.
func startTestServer(t *testing.T, e *Engine) (*http.Client, string, func()) {
	t.Helper()
	srv, err := NewServer(e, zap.NewNop())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = srv.Serve(ctx); close(done) }()

	// Wait for the listener to be reachable.
	base, client := dialControl(t, srv)
	cleanup := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	// Wrap client so the bearer token (if any) is attached.
	token := srv.Token()
	tc := &http.Client{Transport: bearerTransport{rt: client.Transport, token: token}}
	return tc, base, cleanup
}

type bearerTransport struct {
	rt    http.RoundTripper
	token string
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if b.token != "" {
		r.Header.Set("Authorization", "Bearer "+b.token)
	}
	// A nil Transport on an http.Client means "use http.DefaultTransport", so a
	// client built as &http.Client{} carries a nil here. The Unix dialer sets an
	// explicit Transport (it has to, to dial the socket) and the Windows one
	// does not — it dials plain loopback — so wrapping it dereferenced nil and
	// panicked, on Windows only. Nothing caught it until the Windows test job
	// existed to run these at all.
	rt := b.rt
	if rt == nil {
		rt = http.DefaultTransport
	}
	return rt.RoundTrip(r)
}

func get(t *testing.T, c *http.Client, base, path string) (int, []byte) {
	t.Helper()
	resp, err := c.Get(base + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

func post(t *testing.T, c *http.Client, base, path, body string) (int, []byte) {
	t.Helper()
	resp, err := c.Post(base+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, rb
}

func TestStatusRoute(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := get(t, c, base, "/status")
	if code != http.StatusOK {
		t.Fatalf("status code = %d, body=%s", code, body)
	}
	var st statusPayload
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("unmarshal status: %v (%s)", err, body)
	}
	// Fresh temp dir: not enrolled, not logged in.
	if st.Enrolled {
		t.Errorf("expected not enrolled")
	}
	if st.LoggedIn {
		t.Errorf("expected not logged in")
	}
}

func TestStatusReflectsLoggedInUser(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	// Persist a token with a decodable JWT (sub/email/exp).
	tok := &sso.Tokens{AccessToken: makeJWT("user-42", "u@example.com", time.Now().Add(time.Hour).Unix()), ExpiresAt: time.Now().Add(time.Hour).Unix()}
	if err := saveToken(e.configDir, tok); err != nil {
		t.Fatal(err)
	}
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := get(t, c, base, "/status")
	if code != http.StatusOK {
		t.Fatalf("code=%d body=%s", code, body)
	}
	var st statusPayload
	_ = json.Unmarshal(body, &st)
	if !st.LoggedIn || st.UserSub != "user-42" || st.UserEmail != "u@example.com" {
		t.Fatalf("status did not reflect user: %+v", st)
	}
}

// An access token past its expiry is not a finished session while a refresh
// token can renew it: the engine refreshes on demand (AccessToken), so the app
// has nothing to ask the person for. Reporting it as expired put a red "session
// expired" on the phone after any hour of not using the app.
func TestAnExpiredAccessTokenWithARefreshTokenIsNotAnExpiredSession(t *testing.T) {
	past := time.Now().Add(-time.Hour).Unix()
	for _, tc := range []struct {
		name    string
		refresh string
		want    bool
	}{
		{"refreshable", "refresh-token", false},
		{"nothing to refresh with", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEngine(t, &fakeBackend{})
			tok := &sso.Tokens{AccessToken: makeJWT("user-42", "u@example.com", past), ExpiresAt: past, RefreshToken: tc.refresh}
			if err := saveToken(e.configDir, tok); err != nil {
				t.Fatal(err)
			}
			c, base, done := startTestServer(t, e)
			defer done()
			code, body := get(t, c, base, "/status")
			if code != http.StatusOK {
				t.Fatalf("code=%d body=%s", code, body)
			}
			var st statusPayload
			_ = json.Unmarshal(body, &st)
			if !st.LoggedIn || st.TokenExpired != tc.want {
				t.Fatalf("logged_in=%v token_expired=%v, want token_expired=%v", st.LoggedIn, st.TokenExpired, tc.want)
			}
		})
	}
}

func TestLogoutRoute(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := post(t, c, base, "/logout", "")
	if code != http.StatusOK {
		t.Fatalf("logout code=%d body=%s", code, body)
	}
}

func TestEnrollBadJSON(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	c, base, done := startTestServer(t, e)
	defer done()

	code, _ := post(t, c, base, "/enroll", "{not json")
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad JSON, got %d", code)
	}
}

func TestEnrollMissingCode(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	c, base, done := startTestServer(t, e)
	defer done()

	code, _ := post(t, c, base, "/enroll", `{"code":""}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing code, got %d", code)
	}
}

// TestEnrollUsesTheServerTheGUISends is the desktop enrol screen's request on a
// fresh install: no agent.json, so no configured server, and the user's typed
// URL in the body. The engine used to refuse the body as an unknown field.
func TestEnrollUsesTheServerTheGUISends(t *testing.T) {
	be := &fakeBackend{}
	e := newTestEngine(t, be)
	e.serverURL = "" // a fresh install has no server of its own
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := post(t, c, base, "/enroll", `{"code":"ABCD2345","server":" https://idp.example.com/ "}`)
	if code != http.StatusOK {
		t.Fatalf("enroll with a server: code=%d body=%s", code, body)
	}
	if be.enrollServerURL != "https://idp.example.com" {
		t.Errorf("enrolled against %q, want the server the GUI sent", be.enrollServerURL)
	}
	var out enrollPayload
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, body)
	}
	if out.ServerURL != "https://idp.example.com" {
		t.Errorf("result names server %q, want https://idp.example.com", out.ServerURL)
	}
}

// TestEnrollWithoutAServerUsesTheConfiguredOne keeps the old request working,
// and keeps refusing it on a device that has no server to fall back on.
func TestEnrollWithoutAServerUsesTheConfiguredOne(t *testing.T) {
	be := &fakeBackend{}
	e := newTestEngine(t, be)
	c, base, done := startTestServer(t, e)
	defer done()

	if code, body := post(t, c, base, "/enroll", `{"code":"ABCD2345"}`); code != http.StatusOK {
		t.Fatalf("enroll without a server: code=%d body=%s", code, body)
	}
	if be.enrollServerURL != "https://openidx.test" {
		t.Errorf("enrolled against %q, want the configured server", be.enrollServerURL)
	}

	fresh := &fakeBackend{}
	e2 := newTestEngine(t, fresh)
	e2.serverURL = ""
	if _, err := e2.enrollAt("ABCD2345", ""); err == nil {
		t.Error("enrolment with no server given and none configured succeeded")
	}
	if fresh.enrollCalled {
		t.Error("the backend was called with no server to enrol against")
	}
}

// TestEnrollStillRefusesAnUnknownField: accepting "server" must not loosen the
// strict decoder, which is what turns a misspelt field into a 400 rather than a
// silently ignored value.
func TestEnrollStillRefusesAnUnknownField(t *testing.T) {
	be := &fakeBackend{}
	e := newTestEngine(t, be)
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := post(t, c, base, "/enroll", `{"code":"ABCD2345","server_url":"https://idp.example.com"}`)
	if code != http.StatusBadRequest {
		t.Fatalf("an unknown field was accepted: code=%d body=%s", code, body)
	}
	if be.enrollCalled {
		t.Error("the backend was called for a request the decoder refused")
	}
}

// TestEnrollRefusesAServerThatIsNotHTTPS: the enrolment code and the agent
// credential the server answers with must not cross the network in the clear.
func TestEnrollRefusesAServerThatIsNotHTTPS(t *testing.T) {
	for _, server := range []string{
		"http://idp.example.com",
		"ftp://idp.example.com",
		"idp.example.com",
		"https://",
	} {
		t.Run(server, func(t *testing.T) {
			be := &fakeBackend{}
			e := newTestEngine(t, be)
			c, base, done := startTestServer(t, e)
			defer done()

			reqBody, _ := json.Marshal(map[string]string{"code": "ABCD2345", "server": server})
			code, body := post(t, c, base, "/enroll", string(reqBody))
			if code != http.StatusBadRequest {
				t.Fatalf("server %q: code=%d body=%s, want 400", server, code, body)
			}
			if be.enrollCalled {
				t.Errorf("server %q reached the backend", server)
			}
		})
	}
}

// TestCheckServerURLAllowsHTTPSAndLoopbackHTTP is the other side: a real server
// over https, and a server on this machine over http, which is how a developer
// runs one.
func TestCheckServerURLAllowsHTTPSAndLoopbackHTTP(t *testing.T) {
	for _, server := range []string{
		"https://idp.example.com",
		"https://idp.example.com:8443/base",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	} {
		if err := checkServerURL(server); err != nil {
			t.Errorf("checkServerURL(%q) = %v, want accepted", server, err)
		}
	}
}

// TestAFailedEnrollmentKeepsTheConfiguredServer: the server the GUI sends
// becomes the engine's only once enrolment succeeds. A mistyped URL that fails
// must not become the server a later sign-in or enrolment talks to.
func TestAFailedEnrollmentKeepsTheConfiguredServer(t *testing.T) {
	be := &fakeBackend{enrollErr: errors.New("invalid enrollment code")}
	e := newTestEngine(t, be)
	c, base, done := startTestServer(t, e)
	defer done()

	if code, body := post(t, c, base, "/enroll", `{"code":"ABCD2345","server":"https://typo.example.com"}`); code == http.StatusOK {
		t.Fatalf("a failing enrolment answered 200: %s", body)
	}

	be.enrollErr = nil
	if code, body := post(t, c, base, "/enroll", `{"code":"ABCD2345"}`); code != http.StatusOK {
		t.Fatalf("retry without a server: code=%d body=%s", code, body)
	}
	if be.enrollServerURL != "https://openidx.test" {
		t.Errorf("after a failed enrolment the engine talks to %q, want the configured server", be.enrollServerURL)
	}
}

func TestPamListRequiresAuth(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	c, base, done := startTestServer(t, e)
	defer done()

	// No cached token → 401.
	code, body := get(t, c, base, "/pam/entries")
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session, got %d body=%s", code, body)
	}
}

func TestPamListWithSession(t *testing.T) {
	be := &fakeBackend{entries: []desktoppam.Entry{{ID: "e1", Name: "prod-db"}}}
	e := newTestEngine(t, be)
	if err := saveToken(e.configDir, &sso.Tokens{AccessToken: "opaque-token"}); err != nil {
		t.Fatal(err)
	}
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := get(t, c, base, "/pam/entries")
	if code != http.StatusOK {
		t.Fatalf("code=%d body=%s", code, body)
	}
	var entries []desktoppam.Entry
	if err := json.Unmarshal(body, &entries); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, body)
	}
	if len(entries) != 1 || entries[0].ID != "e1" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
}

func TestPamConnectMissingEntryID(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	if err := saveToken(e.configDir, &sso.Tokens{AccessToken: "t"}); err != nil {
		t.Fatal(err)
	}
	c, base, done := startTestServer(t, e)
	defer done()

	code, _ := post(t, c, base, "/pam/connect", `{"entry_id":""}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", code)
	}
}

func TestPamConnectWithSession(t *testing.T) {
	be := &fakeBackend{connectURL: "https://guac.test/session/abc"}
	e := newTestEngine(t, be)
	if err := saveToken(e.configDir, &sso.Tokens{AccessToken: "t"}); err != nil {
		t.Fatal(err)
	}
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := post(t, c, base, "/pam/connect", `{"entry_id":"e1"}`)
	if code != http.StatusOK {
		t.Fatalf("code=%d body=%s", code, body)
	}
	var out map[string]string
	_ = json.Unmarshal(body, &out)
	if out["connect_url"] != "https://guac.test/session/abc" {
		t.Fatalf("unexpected connect_url: %s", out["connect_url"])
	}
}

func TestPamRequestPassesReason(t *testing.T) {
	be := &fakeBackend{}
	e := newTestEngine(t, be)
	if err := saveToken(e.configDir, &sso.Tokens{AccessToken: "t"}); err != nil {
		t.Fatal(err)
	}
	c, base, done := startTestServer(t, e)
	defer done()

	code, _ := post(t, c, base, "/pam/request", `{"entry_id":"e1","reason":"oncall"}`)
	if code != http.StatusOK {
		t.Fatalf("code=%d", code)
	}
	if be.requestedEntry != "e1" || be.requestedReason != "oncall" {
		t.Fatalf("backend got entry=%q reason=%q", be.requestedEntry, be.requestedReason)
	}
}

func TestZitiDialMissingService(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	c, base, done := startTestServer(t, e)
	defer done()

	code, _ := post(t, c, base, "/ziti/dial", `{"service":""}`)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", code)
	}
}

func TestZitiDialAndClose(t *testing.T) {
	e := newTestEngine(t, &fakeBackend{})
	// Provide a fake identity file so the identity-present guard passes.
	idPath := filepath.Join(e.configDir, "ziti-identity.json")
	if err := os.WriteFile(idPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	c, base, done := startTestServer(t, e)
	defer done()

	code, body := post(t, c, base, "/ziti/dial", `{"service":"openidx-rdp"}`)
	if code != http.StatusOK {
		t.Fatalf("dial code=%d body=%s", code, body)
	}
	var out map[string]string
	_ = json.Unmarshal(body, &out)
	if out["local_addr"] != "127.0.0.1:65000" {
		t.Fatalf("unexpected local_addr: %s", out["local_addr"])
	}
	// Idempotent reuse.
	code, _ = post(t, c, base, "/ziti/dial", `{"service":"openidx-rdp"}`)
	if code != http.StatusOK {
		t.Fatalf("second dial code=%d", code)
	}
	// Close.
	code, _ = post(t, c, base, "/ziti/close", `{"service":"openidx-rdp"}`)
	if code != http.StatusOK {
		t.Fatalf("close code=%d", code)
	}
	// Closing again → 500 (no active bridge).
	code, _ = post(t, c, base, "/ziti/close", `{"service":"openidx-rdp"}`)
	if code == http.StatusOK {
		t.Fatalf("expected error closing an already-closed bridge")
	}
}

// ---- test helpers ----

// saveToken writes a cached OAuth token to the engine config dir using the same
// on-disk format authstore expects.
func saveToken(dir string, t *sso.Tokens) error {
	data, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "user-tokens.json"), data, 0600)
}

// makeJWT builds an unsigned (alg=none-style) JWT with the given claims; only
// the payload segment is decoded by the engine (display-only).
func makeJWT(sub, email string, exp int64) string {
	header := base64URL(`{"alg":"none","typ":"JWT"}`)
	payload := base64URL(fmt.Sprintf(`{"sub":%q,"email":%q,"exp":%d}`, sub, email, exp))
	return header + "." + payload + ".signature"
}

func base64URL(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}
