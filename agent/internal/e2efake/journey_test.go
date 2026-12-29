package e2efake

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/openidx/openidx/agent/internal/agent"
	"github.com/openidx/openidx/agent/internal/devicekey"
	"github.com/openidx/openidx/agent/internal/devicestate"
	"github.com/openidx/openidx/agent/internal/enrollment"
	"github.com/openidx/openidx/agent/internal/ipc"
	"github.com/openidx/openidx/agent/internal/transport"
	"github.com/openidx/openidx/agent/internal/tray"
)

const contractDir = "../../../api/agent-v1"

// start serves a fake server over TLS under its own test CA.
func start(t *testing.T) (srv *Server, url, caPEM string) {
	t.Helper()
	srv, err := New(zap.NewNop(), contractDir, "journey-token")
	if err != nil {
		t.Fatal(err)
	}
	ca, cert, err := TestCA()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	t.Cleanup(func() { _ = transport.SetNetworkOptions(transport.NetworkOptions{}) })
	return srv, ts.URL, string(ca)
}

// The journey with the agent's own code: it enrols under the test CA, its
// signed requests are taken, and a revoke reaches it.
func TestAgentJourney(t *testing.T) {
	srv, url, ca := start(t)
	dir := t.TempDir()
	admin := httptest.NewServer(srv.Admin())
	defer admin.Close()
	ctx := context.Background()

	if _, err := enrollment.EnrollWithOptions(zap.NewNop(), enrollment.Options{
		ServerURL: url, Token: "journey-token", ConfigDir: dir, ServerCA: ca,
		ManifestExplicit: true, KeepToken: true,
	}); err != nil {
		t.Fatal(err)
	}
	a, err := agent.NewAgent(zap.NewNop(), dir)
	if err != nil {
		t.Fatal(err)
	}
	// The enrol command also seals the token it was given; the installed agent
	// holds both copies.
	if err := agent.SaveSealedToken(dir, "journey-token"); err != nil {
		t.Fatal(err)
	}
	sealed := []string{agent.SealedTokenPath(dir), enrollment.SealedTokenPath(dir)}
	for _, f := range sealed {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("after enrolment: %v", err)
		}
	}
	a.DisableRemoteSupport = true // as the Windows service runs it
	a.RegisterBuiltinChecks()
	if err := ServerSaw(admin.URL, "reported")(ctx); err == nil {
		t.Fatal("reported before the agent ran")
	}
	if err := a.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	for _, what := range []string{"enrolled", "reported"} {
		if err := ServerSaw(admin.URL, what)(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := ServerSaw(admin.URL, "refused-revoked")(ctx); err == nil {
		t.Fatal("refused as revoked before the revoke")
	}

	if _, err := ServerState(ctx, http.MethodPost, admin.URL+"/revoke"); err != nil {
		t.Fatal(err)
	}
	if err := a.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if !a.Revoked() {
		t.Error("the agent does not know it was revoked")
	}
	if err := ServerSaw(admin.URL, "refused-revoked")(ctx); err != nil {
		t.Error(err)
	}
	for _, f := range sealed {
		if _, err := os.Stat(f); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s outlived the revoke: %v", filepath.Base(f), err)
		}
	}
}

// Without the CA the agent does not talk to the server at all.
func TestAgentNeedsTheTestCA(t *testing.T) {
	srv, url, _ := start(t)
	_, err := enrollment.EnrollWithOptions(zap.NewNop(), enrollment.Options{
		ServerURL: url, Token: "journey-token", ConfigDir: t.TempDir(), ManifestExplicit: true,
	})
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("enrol = %v, want a certificate error", err)
	}
	if st := srv.State(); st.Enrollments != 0 {
		t.Errorf("state %+v", st)
	}
}

// A request the access service would refuse is refused and fails the journey's
// waits: no signature, another key's, and a signature sent twice.
func TestSignaturesAreHeld(t *testing.T) {
	srv, url, ca := start(t)
	dir := t.TempDir()
	if _, err := enrollment.EnrollWithOptions(zap.NewNop(), enrollment.Options{
		ServerURL: url, Token: "journey-token", ConfigDir: dir, ServerCA: ca, ManifestExplicit: true,
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := agent.LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	key, err := devicekey.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	other, err := devicekey.OpenOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	get := func(ts, sig string) int {
		req := httptest.NewRequest(http.MethodGet, routes+"config", nil)
		req.Header.Set("Authorization", "Bearer "+cfg.AuthToken)
		req.Header.Set("X-Agent-ID", cfg.AgentID)
		req.Header.Set(devicekey.HeaderTimestamp, ts)
		req.Header.Set(devicekey.HeaderSignature, sig)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w.Code
	}
	sign := func(k devicekey.Key) (string, string) {
		ts, sig, err := devicekey.Signer{Key: k, AgentID: cfg.AgentID}.SignRequest(http.MethodGet, routes+"config", nil)
		if err != nil {
			t.Fatal(err)
		}
		return ts, sig
	}

	ts, sig := sign(key)
	if code := get(ts, sig); code != http.StatusOK {
		t.Fatalf("a signed request = %d", code)
	}
	if code := get(ts, sig); code != http.StatusUnauthorized {
		t.Errorf("the same signature again = %d", code)
	}
	if code := get(sign(other)); code != http.StatusUnauthorized {
		t.Errorf("another key's signature = %d", code)
	}
	if code := get("", ""); code != http.StatusUnauthorized {
		t.Errorf("no signature = %d", code)
	}
	if st := srv.State(); len(st.Refused) != 3 || st.Configs != 1 {
		t.Errorf("state %+v", st)
	}
	admin := httptest.NewServer(srv.Admin())
	defer admin.Close()
	if err := ServerSaw(admin.URL, "up")(context.Background()); err == nil {
		t.Error("a wait passed although the server had refused requests")
	}
}

// The tray's wait reads the line the tray writes, and the last one counts.
func TestTrayShows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tray.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	logger := zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig()), f, zap.InfoLevel))
	ctx := context.Background()

	if _, err := f.WriteString("systray: not a JSON line\n"); err != nil {
		t.Fatal(err)
	}
	if err := TrayShows(path, string(devicestate.Enrolled))(ctx); err == nil {
		t.Fatal("passed on a log with no status")
	}
	tray.LogStatus(logger, devicestate.Enrolled, "Device: enrolled")
	if err := TrayShows(path, string(devicestate.Enrolled))(ctx); err != nil {
		t.Fatal(err)
	}
	tray.LogStatus(logger, devicestate.Revoked, "Device: revoked")
	if err := TrayShows(path, string(devicestate.Enrolled))(ctx); err == nil {
		t.Error("an earlier line counted")
	}
	if err := TrayShows(path, string(devicestate.Revoked))(ctx); err != nil {
		t.Error(err)
	}
}

func TestServiceShows(t *testing.T) {
	shows := func(st ipc.Status, want string) error {
		return ServiceShows(func() (*ipc.Status, error) { return &st, nil }, want)(context.Background())
	}
	enrolled := ipc.Status{Enrolled: true, LastReportAt: "2026-12-01T10:00:00Z"}
	revoked := ipc.Status{Enrolled: true, Revoked: true}
	if err := shows(enrolled, string(devicestate.Enrolled)); err != nil {
		t.Error(err)
	}
	if err := shows(revoked, string(devicestate.Revoked)); err != nil {
		t.Error(err)
	}
	if shows(ipc.Status{Enrolled: true}, string(devicestate.Enrolled)) == nil {
		t.Error("enrolled passed before a posture cycle")
	}
	if shows(revoked, string(devicestate.Enrolled)) == nil || shows(enrolled, string(devicestate.Revoked)) == nil {
		t.Error("the wrong state passed")
	}
}

// Every wait ends.
func TestWaitTimesOut(t *testing.T) {
	err := Wait(context.Background(), 30*time.Millisecond, 10*time.Millisecond,
		ServiceShows(ipc.Query, string(devicestate.Revoked)))
	if err == nil || !strings.Contains(err.Error(), "after 30ms") {
		t.Fatalf("Wait = %v", err)
	}
}
