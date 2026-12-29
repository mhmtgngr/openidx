//go:build !windows

package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/devicekey"
	"github.com/openidx/openidx/agent/internal/transport"
)

// strictServer accepts a request only with a signature by key that it has not
// seen, as the access service does once a device signs its requests.
type strictServer struct {
	key *ecdsa.PublicKey

	mu       sync.Mutex
	used     map[string]bool
	accepted map[string]int
	refused  []string
	reports  []reportPayload
	config   string
}

func (s *strictServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	path := strings.TrimPrefix(r.URL.Path, agentRoutes)
	target := r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	sig := r.Header.Get(devicekey.HeaderSignature)
	raw, _ := base64.StdEncoding.DecodeString(sig)
	unix, _ := strconv.ParseInt(r.Header.Get(devicekey.HeaderTimestamp), 10, 64)
	in, err := devicekey.RequestSigningInput(r.Method, target, r.Header.Get("X-Agent-ID"), unix, body)
	digest := sha256.Sum256(in)

	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || !ecdsa.VerifyASN1(s.key, digest[:], raw) || s.used[sig] {
		s.refused = append(s.refused, r.Method+" "+target)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"device_signature_required"}`))
		return
	}
	s.used[sig] = true
	s.accepted[path]++
	switch path {
	case "config":
		_, _ = w.Write([]byte(s.config))
	case "report":
		var p reportPayload
		_ = json.Unmarshal(body, &p)
		s.reports = append(s.reports, p)
		w.WriteHeader(http.StatusAccepted)
	default:
		_, _ = w.Write([]byte(`{}`))
	}
}

func newStrictServer(t *testing.T, dir string) (*strictServer, *httptest.Server) {
	t.Helper()
	key, err := devicekey.OpenOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := &strictServer{key: key.Public(), used: map[string]bool{}, accepted: map[string]int{},
		config: `{"checks":[],"report_interval":"1h"}`}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv
}

func strictAgent(t *testing.T, dir, serverURL string) *Agent {
	t.Helper()
	saveTestConfig(t, dir, &AgentConfig{ServerURL: serverURL, AgentID: "agent-1", DeviceID: "d", AuthToken: "tok", DeviceKeyBound: true})
	a, err := NewAgent(zap.NewNop(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// noKeyHere makes this process one that cannot use the device key, and serve
// the one that signs for it.
func noKeyHere(t *testing.T, serve func(method, path string, body []byte) (string, string, error)) {
	t.Helper()
	oldOpen, oldAsk := openExistingDeviceKey, askServiceToSign
	openExistingDeviceKey = func(string) (devicekey.Key, error) { return nil, errors.New("access denied") }
	askServiceToSign = serve
	t.Cleanup(func() { openExistingDeviceKey, askServiceToSign = oldOpen, oldAsk })
}

// The service's whole cycle, from its first request on: the configuration with
// its commands, a command's result and the report are signed.
func TestEveryRequestOfTheServiceIsSigned(t *testing.T) {
	dir := t.TempDir()
	s, srv := newStrictServer(t, dir)
	s.config = `{"checks":[],"report_interval":"1h","commands":[{"id":"c1","kind":"no-such-kind"}]}`
	a := strictAgent(t, dir, srv.URL)
	a.RunCommands = true
	for range 2 {
		if err := a.RunOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.refused) != 0 || s.accepted["config"] != 2 || len(s.reports) != 2 || s.accepted["commands/c1/result"] == 0 {
		t.Errorf("accepted %v, refused %v", s.accepted, s.refused)
	}
	for _, r := range s.reports {
		if !r.SignsRequests {
			t.Error("a report does not say that the agent signs its requests")
		}
	}
}

// The tray's requests, in a process that cannot use the key: the service signs
// them, over the pipe, with the same key.
func TestTheServiceSignsForTheTray(t *testing.T) {
	dir := t.TempDir()
	s, srv := newStrictServer(t, dir)
	service := strictAgent(t, dir, srv.URL)
	open := openExistingDeviceKey
	noKeyHere(t, func(method, path string, body []byte) (string, string, error) {
		tray := openExistingDeviceKey
		openExistingDeviceKey = open
		defer func() { openExistingDeviceKey = tray }()
		return service.SignForSession(method, path, body)
	})

	tray := strictAgent(t, dir, srv.URL)
	tray.RemoteSupportOnly = true
	if err := tray.SyncConfig(context.Background()); err != nil {
		t.Errorf("config: %v", err)
	}
	if err := tray.client.SendConsent("s1", "grant"); err != nil {
		t.Errorf("consent: %v", err)
	}
	client := transport.NewClient(srv.URL, "tok", "agent-1")
	client.SetSigner(RequestSigner(dir, "agent-1"))
	if _, err := client.Claim("access-token"); err != nil {
		t.Errorf("claim: %v", err)
	}
	// The server here speaks no WebSocket; what matters is that it was let in.
	_, err := tray.dialSignaling(context.Background(), &RemoteSupportBlock{WSPath: agentRoutes + "remote-support/sessions/s1/ws"},
		"ws"+strings.TrimPrefix(srv.URL, "http")+agentRoutes+"remote-support/sessions/s1/ws", http.Header{"X-Agent-Id": {"agent-1"}})
	if err == nil {
		t.Error("connected to a server that speaks no WebSocket")
	}
	if err := client.ReportResults([]byte(`{}`)); err == nil {
		t.Error("the service signed a report for the tray")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, path := range []string{"config", "claim", "remote-support/sessions/s1/consent", "remote-support/sessions/s1/ws"} {
		if s.accepted[path] != 1 {
			t.Errorf("%s was accepted %d times, want once", path, s.accepted[path])
		}
	}
	if len(s.refused) != 1 || !strings.HasSuffix(s.refused[0], "/report") {
		t.Errorf("refused %v, want the report alone", s.refused)
	}
}

// With no key and no service the request goes out unsigned: a server that does
// not hold the device to its key takes it, and one that does is not mistaken
// for one that refuses the credential.
func TestWithNothingToSignWithTheRequestIsUnsigned(t *testing.T) {
	dir := t.TempDir()
	_, strict := newStrictServer(t, dir)
	noKeyHere(t, func(string, string, []byte) (string, string, error) { return "", "", errors.New("not running") })

	var headers http.Header
	lenient := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = r.Header.Clone()
		_, _ = w.Write([]byte(`{"checks":[]}`))
	}))
	defer lenient.Close()
	if err := strictAgent(t, dir, lenient.URL).SyncConfig(context.Background()); err != nil {
		t.Errorf("an unsigned request to a server that takes it: %v", err)
	}
	if headers.Get(devicekey.HeaderSignature) != "" || headers.Get(devicekey.HeaderTimestamp) != "" {
		t.Errorf("signature headers without a signature: %v", headers)
	}
	err := strictAgent(t, dir, strict.URL).SyncConfig(context.Background())
	if !errors.Is(err, transport.ErrDeviceSignatureRequired) || errors.Is(err, transport.ErrAgentAuthInvalid) {
		t.Errorf("a server that wants the signature: %v", err)
	}
}

func TestWhatIsSignedForTheUsersPrograms(t *testing.T) {
	const session = agentRoutes + "remote-support/sessions/s1/"
	for _, r := range [][2]string{
		{"GET", agentRoutes + "config"}, {"POST", agentRoutes + "claim"}, {"POST", session + "consent"}, {"GET", session + "ws"},
	} {
		if !signedForSession(r[0], r[1]) {
			t.Errorf("%v is refused", r)
		}
	}
	for _, r := range [][2]string{
		{"POST", agentRoutes + "report"}, {"POST", agentRoutes + "diagnostics"}, {"POST", agentRoutes + "commands/c1/result"},
		{"GET", agentRoutes + "config?commands=1"}, {"POST", agentRoutes + "config"}, {"POST", agentRoutes + "device-key"},
		{"POST", agentRoutes + "windows-apps/report"}, {"POST", session + "ws"}, {"GET", session + "ws?x=1"},
		{"GET", session + "../../report/ws"}, {"POST", agentRoutes + "remote-support/sessions//consent"},
		{"GET", "config"}, {"GET", "/other" + agentRoutes + "config"}, {"POST", agentRoutes + "s1/consent"},
	} {
		if signedForSession(r[0], r[1]) {
			t.Errorf("%v is signed", r)
		}
	}
}
