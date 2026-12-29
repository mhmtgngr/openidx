package enrollment

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/agent/internal/doctor"
	agentziti "github.com/openidx/openidx/agent/internal/ziti"
)

// TestLiveZitiDevice is the device half of the live OpenZiti job
// (scripts/live-ziti-test.sh): internal/access TestLiveOpenZiti makes the
// service and the identity on a running controller and runs this twice, with
// the grant in place and after removing it. The agent enrols with its own code
// against a stand-in for the server that hands out the controller's enrolment
// JWT, then dials with the dialer it ships.
func TestLiveZitiDevice(t *testing.T) {
	dir := os.Getenv("OPENIDX_LIVE_ZITI_DEVICE_DIR")
	if dir == "" {
		t.Skip("run by internal/access TestLiveOpenZiti against a live controller")
	}
	service := os.Getenv("OPENIDX_LIVE_ZITI_SERVICE")
	want := os.Getenv("OPENIDX_LIVE_ZITI_WANT")
	identity := filepath.Join(dir, zitiIdentityFile)

	if jwt := os.Getenv("OPENIDX_LIVE_ZITI_JWT"); jwt != "" {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agent_id": "live-agent", "device_id": "live-device", "auth_token": "live-token",
				"status": "active", "ziti_jwt": jwt,
			})
		}))
		defer srv.Close()
		res, err := EnrollWithOptions(zap.NewNop(), Options{ServerURL: srv.URL, Token: "live", ConfigDir: dir})
		if err != nil {
			t.Fatalf("enrol: %v", err)
		}
		if res.ZitiIdentity != identity {
			t.Fatalf("the agent did not enrol an overlay identity (got %q)", res.ZitiIdentity)
		}
	}

	trace := doctor.TraceApp(service, func() (doctor.AppOverlay, error) { return agentziti.OpenTrace(identity) })
	d, err := agentziti.NewDialer(identity)
	if err != nil {
		t.Fatalf("load the identity: %v", err)
	}
	defer d.Close()

	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		Dial:              func(string, string) (net.Conn, error) { return d.Dial(service) }, //nolint:staticcheck // the SDK dials by service name
	}}

	switch want {
	case "reachable":
		var body []byte
		// The router learns of a new terminator a moment after the controller.
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(time.Second) {
			var resp *http.Response
			if resp, err = client.Get("http://service.invalid/"); err == nil {
				body, err = io.ReadAll(resp.Body)
				resp.Body.Close()
			}
			if err == nil || time.Now().After(deadline) {
				break
			}
		}
		if err != nil {
			t.Fatalf("dial %s with the grant in place: %v", service, err)
		}
		if got := string(body); got != os.Getenv("OPENIDX_LIVE_ZITI_BODY") {
			t.Fatalf("the target answered %q", got)
		}
		if trace.Failed() {
			t.Fatalf("doctor --app on a working path: %+v", trace.Steps)
		}
	case "refused":
		conn, err := d.Dial(service)
		if err == nil {
			conn.Close()
			t.Fatalf("dial %s succeeded after the grant was removed", service)
		}
		if !strings.Contains(err.Error(), service) {
			t.Fatalf("the dial failed for another reason than the service: %v", err)
		}
		t.Logf("dial refused: %v", err)
		for _, s := range trace.Steps {
			if s.ID == doctor.AppStepService && s.Status == doctor.StatusFail {
				return
			}
		}
		t.Fatalf("doctor --app did not stop at the service: %+v", trace.Steps)
	default:
		t.Fatalf("OPENIDX_LIVE_ZITI_WANT = %q", want)
	}
}
