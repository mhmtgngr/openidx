package access

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// The check of a published target is made when the target is connected, not
// only when it is written: a route or an application stored before the check
// existed, or stored by a path that did not make it, is judged at the dial.

// The data plane opens a private target and does not open a target that names
// the platform, even when the route was stored with it.
func TestTheProxyOpensAPrivateTargetAndDoesNotDialAPlatformAddressStoredBeforeTheCheck(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)

	private, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "upstream-ok") })
	loopback, loopbackHits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "internal secret") })
	nw := &fakeNet{}
	nw.route("10.0.0.5:8080", private)
	nw.route(loopback.Listener.Addr().String(), loopback)
	pinPublishGuard(t, newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}), nw)

	openHost := "open-" + f.suffix + ".example.test"
	storedHost := "stored-" + f.suffix + ".example.test"
	openSession := f.seedLiveProxySession(t, e, f.orgA, f.userA,
		f.seedProxyRoute(t, f.orgA, openHost, "http://app.corp.example:8080"))
	storedSession := f.seedLiveProxySession(t, e, f.orgA, f.userA,
		f.seedProxyRoute(t, f.orgA, storedHost, "http://"+loopback.Listener.Addr().String()))

	srv := httptest.NewServer(e.r)
	t.Cleanup(srv.Close)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(host, token string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/payslips", nil)
		req.Host = host
		req.AddCookie(&http.Cookie{Name: "_openidx_proxy_session", Value: token})
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", host, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// Allowed: a private target answers with the upstream's body.
	if code, body := get(openHost, openSession.token); code != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("a private target: %d %q, want 200 with the upstream's body", code, body)
	}

	// Refused: the stored target names the access service's own loopback. The
	// answer is a gateway error and the upstream is not reached.
	before := loopbackHits.Load()
	if code, body := get(storedHost, storedSession.token); code != http.StatusBadGateway || strings.Contains(body, "internal secret") {
		t.Fatalf("a stored loopback target: %d %q, want 502 without the upstream's body", code, body)
	}
	if got := loopbackHits.Load(); got != before {
		t.Errorf("the loopback upstream was reached %d times for a refused target", got-before)
	}
}

// Discovery judges the target and the specification URL before it connects,
// and records the refusal where the operator reads why nothing was found.
func TestDiscoveryOfAnAppStoredWithAPlatformTargetRecordsTheRefusal(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)

	const document = `{"openapi":"3.0.0","paths":{"/orders":{"get":{}}}}`
	private, _ := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, document)
	})
	loopback, loopbackHits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, document)
	})
	nw := &fakeNet{}
	nw.route("10.0.0.5:8080", private)
	nw.route(loopback.Listener.Addr().String(), loopback)
	pinPublishGuard(t, newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}), nw)

	seed := func(name, target string) string {
		t.Helper()
		var id string
		if err := f.db.Pool.QueryRow(f.ctx, `
			INSERT INTO published_apps (name, target_url, status, org_id)
			VALUES ($1, $2, 'pending', $3::uuid) RETURNING id::text`,
			name+"-"+f.suffix, target, f.orgA).Scan(&id); err != nil {
			t.Fatalf("seed app %s: %v", name, err)
		}
		return id
	}
	openApp := seed("open", "http://app.corp.example:8080")
	refusedApp := seed("refused", "http://"+loopback.Listener.Addr().String())

	ctx, cancel := discoveryContext(orgctx.Org{ID: f.orgA})
	defer cancel()
	e.svc.runAppDiscovery(ctx, openApp, f.orgA)
	e.svc.runAppDiscovery(ctx, refusedApp, f.orgA)

	status := func(id string) (string, string) {
		t.Helper()
		var s, derr string
		if err := f.db.Pool.QueryRow(f.ctx,
			`SELECT status, COALESCE(discovery_error, '') FROM published_apps WHERE id = $1::uuid`, id).Scan(&s, &derr); err != nil {
			t.Fatalf("read app %s: %v", id, err)
		}
		return s, derr
	}
	if s, derr := status(openApp); s != "discovered" {
		t.Errorf("a private target ends %q (%s), want discovered", s, derr)
	}
	s, derr := status(refusedApp)
	if s != "error" || !strings.HasPrefix(derr, "target refused") {
		t.Errorf("a loopback target ends %q with %q, want error with a refusal that starts %q", s, derr, "target refused")
	}
	if got := loopbackHits.Load(); got != 0 {
		t.Errorf("discovery reached the loopback target %d times", got)
	}
}
