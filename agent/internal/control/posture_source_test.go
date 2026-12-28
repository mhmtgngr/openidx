package control

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/agent"
)

func engineIn(t *testing.T, dir string) *Engine {
	t.Helper()
	e, err := NewEngine(dir, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func postureOf(t *testing.T, dir string) posturePayload {
	t.Helper()
	out, err := engineIn(t, dir).Posture()
	if err != nil {
		t.Fatalf("Posture: %v", err)
	}
	var p posturePayload
	if err := json.Unmarshal([]byte(out), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestPostureRunsTheServersChecks: the app shows the checks the device is
// configured with, and a plugin's check, which only the service has, is said to
// be unanswered here rather than failed.
func TestPostureRunsTheServersChecks(t *testing.T) {
	up := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"checks":[{"type":"agent_version","severity":"low"},{"type":"acme_plugin","severity":"high"}]}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	if got := postureOf(t, dir); got.Source != "default" || len(got.Checks) < 3 {
		t.Errorf("not enrolled: source %q with %d checks, want the built-in list", got.Source, len(got.Checks))
	}

	if err := (&agent.AgentConfig{ServerURL: srv.URL, AgentID: "a-1", AuthToken: "t"}).Save(dir); err != nil {
		t.Fatal(err)
	}
	got := postureOf(t, dir)
	if got.Source != "server" || len(got.Checks) != 2 || got.Checks[0].Type != "agent_version" {
		t.Fatalf("enrolled: %+v, want the server's two checks", got)
	}
	if got.Unsupported != 1 || got.Errored != 0 || got.Compliance != agent.ComplianceUnknown || got.Compliant {
		t.Errorf("a check this program does not have: %+v", got)
	}

	up = false
	if got := postureOf(t, dir); got.Source != "default" {
		t.Errorf("server down: source %q, want default", got.Source)
	}
}

func TestALargeRequestIsRefused(t *testing.T) {
	s := &Server{engine: engineIn(t, t.TempDir())}
	h := s.authWrap(s.routes())
	send := func(n int) int {
		body := `{"entry_id":"","reason":"` + strings.Repeat("x", n) + `"}`
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/pam/request", strings.NewReader(body)))
		return w.Code
	}
	if got := send(maxRequestBody); got != http.StatusRequestEntityTooLarge {
		t.Errorf("a body over the limit: %d, want 413", got)
	}
	if got := send(1000); got != http.StatusBadRequest {
		t.Errorf("a body under the limit: %d, want 400 for the missing entry_id", got)
	}
}
