package access

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/migrations"
)

// TestLiveOpenZiti runs this repository's controller code against a real
// OpenZiti controller and router (scripts/live-ziti-test.sh starts them): the
// manager bootstraps, creates a service and hosts it, the agent's own code
// enrols a device and dials it (agent/internal/enrollment TestLiveZitiDevice),
// the grant is removed the way a revoked one is, and the same device's dial is
// refused while the service stays up. The path trace is read against the same
// controller before and after.
func TestLiveOpenZiti(t *testing.T) {
	ctrl := os.Getenv("OPENIDX_LIVE_ZITI_CTRL")
	if ctrl == "" {
		t.Skip("needs a live OpenZiti controller and router: scripts/live-ziti-test.sh")
	}
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.Fatal("the live test needs a database")
	}
	t.Cleanup(cleanup)
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}

	identityDir := t.TempDir()
	ca, err := os.ReadFile(os.Getenv("OPENIDX_LIVE_ZITI_CA"))
	if err != nil {
		t.Fatalf("read the controller's CA: %v", err)
	}
	if err := os.WriteFile(filepath.Join(identityDir, "ca.pem"), ca, 0o600); err != nil {
		t.Fatal(err)
	}
	zm, err := NewZitiManager(&config.Config{
		ZitiEnabled:            true,
		ZitiCtrlURL:            ctrl,
		ZitiAdminUser:          os.Getenv("OPENIDX_LIVE_ZITI_USER"),
		ZitiAdminPassword:      os.Getenv("OPENIDX_LIVE_ZITI_PASSWORD"),
		ZitiIdentityDir:        identityDir,
		ZitiHTTPTimeoutSeconds: 20,
	}, db, zap.NewNop())
	if err != nil {
		t.Fatalf("connect to the controller: %v", err)
	}
	t.Cleanup(zm.Close)
	if !zm.IsInitialized() {
		t.Fatal("the manager did not enrol its own identity")
	}

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	name, grant := "live-svc-"+suffix, "live-grant-"+suffix
	body := "answer-" + suffix
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(target.Close)
	host, portText, err := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(portText)

	if _, err := zm.CreateService(ctx, name, []string{name}); err != nil {
		t.Fatalf("create the service: %v", err)
	}
	for _, p := range []struct{ policy, kind, identities string }{
		{name + "-bind", "Bind", "#access-proxy-clients"},
		{name + "-dial-proxy", "Dial", "#access-proxy-clients"},
		{name + "-dial", "Dial", "#" + grant},
	} {
		if _, err := zm.EnsureServicePolicy(ctx, p.policy, p.kind, []string{"#" + name}, []string{p.identities}); err != nil {
			t.Fatalf("policy %s: %v", p.policy, err)
		}
	}
	// The target is this process's own, so it is hosted as the platform's:
	// the publish guard refuses a tenant's target on the platform's addresses.
	if err := zm.HostPlatformService(name, host, port); err != nil {
		t.Fatalf("host the service: %v", err)
	}
	identityID, jwt, err := zm.CreateIdentity(ctx, "live-device-"+suffix, "Device", []string{grant})
	if err != nil || jwt == "" {
		t.Fatalf("create the device identity: %v (jwt %v)", err, jwt != "")
	}

	svc := &Service{db: db, logger: zap.NewNop(), config: &config.Config{}}
	svc.SetZitiManager(zm)
	trace := func() map[string]string {
		m := map[string]string{}
		for _, h := range svc.networkPath(ctx, pathSubject{Type: "device", zitiID: identityID},
			pathApp{service: name}, "") {
			m[h.ID] = h.Status + ":" + h.Code
		}
		return m
	}
	for deadline := time.Now().Add(60 * time.Second); trace()[pathHopTerminator] != "ok:terminator_present"; {
		if time.Now().After(deadline) {
			t.Fatalf("the service never got a terminator: %v", trace())
		}
		time.Sleep(time.Second)
	}

	deviceDir := t.TempDir()
	device := func(want, jwt string) {
		t.Helper()
		cmd := exec.Command("go", "test", "-count=1", "-v", "-run", "^TestLiveZitiDevice$", "./internal/enrollment")
		cmd.Dir = filepath.Join("..", "..", "agent")
		cmd.Env = append(os.Environ(),
			"OPENIDX_LIVE_ZITI_DEVICE_DIR="+deviceDir, "OPENIDX_LIVE_ZITI_SERVICE="+name,
			"OPENIDX_LIVE_ZITI_WANT="+want, "OPENIDX_LIVE_ZITI_BODY="+body, "OPENIDX_LIVE_ZITI_JWT="+jwt)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestLiveZitiDevice") {
			t.Fatalf("the device expecting %q failed: %v\n%s", want, err, out)
		}
	}

	device("reachable", jwt)
	got := trace()
	for hopID, want := range map[string]string{
		pathHopController: "ok:controller_answers",
		pathHopService:    "ok:service_exists",
		pathHopPolicy:     "ok:dial_allowed",
		pathHopTerminator: "ok:terminator_present",
	} {
		if got[hopID] != want {
			t.Errorf("with the grant, %s = %q, want %q", hopID, got[hopID], want)
		}
	}
	// One router hosts it here, which is what router coverage warns about.
	carriers, err := zm.pathCarriers()
	if err != nil {
		t.Fatalf("read what hosts the service: %v", err)
	}
	if hosts := carriers.hosts[carriers.services[name]]; len(hosts) != 1 {
		t.Errorf("online routers hosting the service = %d, want 1", len(hosts))
	}
	for _, hopID := range []string{pathHopIdentity, pathHopRouter} {
		if strings.HasPrefix(got[hopID], pathFail) {
			t.Errorf("with the grant, %s = %q", hopID, got[hopID])
		}
	}

	if err := zm.PatchIdentityRoleAttributes(ctx, identityID, []string{}); err != nil {
		t.Fatalf("remove the grant: %v", err)
	}
	device("refused", "")
	if got := trace()[pathHopPolicy]; got != "fail:dial_not_allowed" {
		t.Errorf("without the grant, policy = %q", got)
	}

	// Refused for the device, not because the service went away.
	client := &http.Client{Transport: zm.ZitiTransport(name), Timeout: 20 * time.Second}
	resp, err := client.Get("http://service.invalid/")
	if err != nil {
		t.Fatalf("the access proxy's own dial after the removal: %v", err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); string(b) != body {
		t.Errorf("the service answered %q", b)
	}
}
