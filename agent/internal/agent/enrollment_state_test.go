package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

// The tray words the device's state from this: the server's last answer, and
// nothing once a sync fails.
func TestEnrollmentStateFollowsTheLastSync(t *testing.T) {
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"checks":[],"enrollment_status":"active","device_trusted":true}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	cfg := &AgentConfig{ServerURL: srv.URL, AgentID: "agent-1", DeviceID: "device-1", AuthToken: "agent-secret"}
	if err := cfg.Save(dir); err != nil {
		t.Fatal(err)
	}
	a, err := NewAgent(zap.NewNop(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if status, trusted := a.EnrollmentState(); status != "" || trusted {
		t.Fatalf("before any sync: %q %v", status, trusted)
	}
	if err := a.SyncConfig(context.Background()); err != nil {
		t.Fatal(err)
	}
	if status, trusted := a.EnrollmentState(); status != "active" || !trusted {
		t.Fatalf("after a sync: %q %v", status, trusted)
	}
	fail = true
	if err := a.SyncConfig(context.Background()); err == nil {
		t.Fatal("the failing sync succeeded")
	}
	if status, trusted := a.EnrollmentState(); status != "" || trusted {
		t.Fatalf("after a failed sync: %q %v", status, trusted)
	}
}
