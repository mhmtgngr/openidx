package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/devicestate"
	"github.com/openidx/openidx/agent/internal/ipc"
)

func noService() (*ipc.Status, error) { return nil, errors.New("no service") }

func enrolledDir(t *testing.T, serverURL string) string {
	t.Helper()
	dir := t.TempDir()
	cfg := &agent.AgentConfig{ServerURL: serverURL, AgentID: "agent-1", DeviceID: "device-1", AuthToken: "agent-secret"}
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

func statusOutput(t *testing.T, dir, lang string, query func() (*ipc.Status, error)) string {
	t.Helper()
	var out strings.Builder
	if err := runStatus(&out, dir, lang, query); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// Without the service, the CLI asks the server and words the answer as the
// tray does, in both languages, for every state.
func TestStatusSaysEveryState(t *testing.T) {
	logger = zap.NewNop()
	cases := map[devicestate.State]struct {
		code    int
		status  string
		trusted bool
	}{
		devicestate.Pending:           {200, "pending", false},
		devicestate.Enrolled:          {200, "active", false},
		devicestate.Trusted:           {200, "active", true},
		devicestate.Suspended:         {200, "suspended", false},
		devicestate.Revoked:           {403, "", false},
		devicestate.CredentialInvalid: {401, "", false},
		devicestate.Unknown:           {500, "", false},
		devicestate.NotEnrolled:       {},
	}
	for _, state := range devicestate.All {
		tc, ok := cases[state]
		if !ok {
			t.Fatalf("no case for %s", state)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.code)
			switch tc.code {
			case 403:
				_, _ = w.Write([]byte(`{"error":"agent has been revoked"}`))
			case 200:
				_ = json.NewEncoder(w).Encode(map[string]any{"enrollment_status": tc.status, "device_trusted": tc.trusted})
			}
		}))
		dir := t.TempDir()
		if state != devicestate.NotEnrolled {
			dir = enrolledDir(t, srv.URL)
		}
		for lang, label := range map[string]string{"en": "Device: ", "tr": "Cihaz: "} {
			want := label + state.In(lang).Word + "\n"
			if out := statusOutput(t, dir, lang, noService); !strings.HasPrefix(out, want) {
				t.Errorf("%s %s: got %q, want it to start %q", state, lang, out, want)
			}
		}
		srv.Close()
	}
}

func TestStatusPrefersTheService(t *testing.T) {
	answer := func() (*ipc.Status, error) {
		return &ipc.Status{Enrolled: true, EnrollmentStatus: "pending"}, nil
	}
	out := statusOutput(t, t.TempDir(), "en", answer)
	if !strings.HasPrefix(out, "Device: Waiting for approval\nAn administrator has to approve") {
		t.Errorf("got %q", out)
	}
}

// A configuration that cannot be read is not reported as "Not enrolled".
func TestStatusDoesNotGuessOverAnUnreadableConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(agent.ConfigPath(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := runStatus(&out, dir, "en", noService); err == nil {
		t.Errorf("no error, printed %q", out.String())
	}
}
