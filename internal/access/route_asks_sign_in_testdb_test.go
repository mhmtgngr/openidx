package access

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

// A PUBLISHED APPLICATION ALWAYS ASKS FOR SIGN-IN.
//
// Assigned people only is a property of a published route (requires_application),
// and it is decided for a person. A marked route whose row says require_auth =
// false asks for sign-in all the same; a hand-made route keeps its setting.

// switchSignInOff leaves the row as an install that had switched sign-in off on
// the route would hold it.
func switchSignInOff(t *testing.T, p *proxyFlow, route string) {
	t.Helper()
	p.f.liveExec(t, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, route)
}

func TestAPublishedRouteAlwaysAsksForSignIn(t *testing.T) {
	p := newProxyFlow(t)
	setEnforcement(p, false)
	upstream := newRecordingUpstream(t)
	host, route, _, _ := boundRoute(t, p, upstream.srv.URL, "nosignin")
	switchSignInOff(t, p, route)

	if r := p.get(t, host, "/", "", http.Header{"Accept": {"text/html"}}); r.status != http.StatusFound {
		t.Errorf("a navigation with no session: %d %s, want the redirect to sign in", r.status, r.body)
	}
	if r := p.get(t, host, "/", "", http.Header{"Accept": {"application/json"}}); r.status != http.StatusUnauthorized {
		t.Errorf("an XHR with no session: %d %s, want 401", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, ""); code == http.StatusOK {
		t.Errorf("forward-auth with no session: %d %s, want it refused", code, body)
	}
	if upstream.count() != 0 {
		t.Fatalf("a request with no session reached the published application (%d)", upstream.count())
	}

	assigned := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	unassigned := p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", host)
	if r := p.get(t, host, "/", assigned, nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Errorf("the assigned person: %d %s (upstream %d), want the application", r.status, r.body, upstream.count())
	}
	if r := p.get(t, host, "/", unassigned, nil); r.status != http.StatusForbidden || !strings.Contains(r.body, "not assigned") {
		t.Errorf("an unassigned person: %d %s, want 403", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, assigned); code != http.StatusOK {
		t.Errorf("forward-auth, assigned: %d %s, want 200", code, body)
	}
	if code, body := p.forwardAuth(t, host, unassigned); code != http.StatusForbidden {
		t.Errorf("forward-auth, unassigned: %d %s, want 403", code, body)
	}
	if upstream.count() != 1 {
		t.Errorf("the upstream received %d requests, want 1", upstream.count())
	}
}

func TestAHandMadeRouteWithSignInOffStillServesWithoutASession(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host, route := handMadeRoute(t, p, upstream.srv.URL, "open", "")
	switchSignInOff(t, p, route)

	decide := func() int {
		resp, _ := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide",
			http.Header{"X-Forwarded-Host": {host}, "X-Forwarded-Uri": {"/x"}, "X-Forwarded-Method": {"GET"},
				"Authorization": {"Bearer " + p.issuer.bearer(t, p.f.operatorA, p.f.orgA, "staff")}}, "")
		return resp.StatusCode
	}
	if r := p.get(t, host, "/x", "", nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Errorf("proxy: %d %s (upstream %d), want 200", r.status, r.body, upstream.count())
	}
	if code := decide(); code != http.StatusOK {
		t.Errorf("forward-auth: %d, want 200", code)
	}
	p.f.liveExec(t, `UPDATE proxy_routes SET inline_policy = 'request.method != "GET"' WHERE id = $1::uuid`, route)
	if r := p.get(t, host, "/x", "", nil); r.status != http.StatusForbidden || upstream.count() != 1 {
		t.Errorf("proxy, rule refuses: %d %s (upstream %d), want 403", r.status, r.body, upstream.count())
	}
	if code := decide(); code != http.StatusForbidden {
		t.Errorf("forward-auth, rule refuses: %d, want 403", code)
	}
}

func TestTheRouteAPIKeepsSignInOnAPublishedRoute(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	_, route, _, _ := boundRoute(t, p, upstream.srv.URL, "apibound")
	_, hand := handMadeRoute(t, p, upstream.srv.URL, "apihand", "")

	put := func(id, body string) (int, string) {
		resp, answer := p.send(t, http.MethodPut, proxyFlowDomain, "/api/v1/access/routes/"+id,
			p.asAdmin(t, p.f.adminA, p.f.orgA, ""), body)
		return resp.StatusCode, answer
	}
	stored := func(id string) string {
		return scalarText(t, p, `SELECT require_auth::text FROM proxy_routes WHERE id = $1::uuid`, id)
	}
	if code, body := put(route, `{"require_auth":false,"description":"x"}`); code != http.StatusBadRequest ||
		!strings.Contains(body, "a published application always asks for sign-in") {
		t.Errorf("switching sign-in off on a published route: %d %s, want 400", code, body)
	}
	if got := stored(route); got != "true" {
		t.Errorf("published route require_auth = %s after the refusal, want true", got)
	}
	if code, body := put(hand, `{"require_auth":false}`); code != http.StatusOK || stored(hand) != "false" {
		t.Errorf("switching sign-in off on a hand-made route: %d %s (stored %s), want 200", code, body, stored(hand))
	}

	// A row already saved with it off: the API says what the proxy does, and the
	// next save writes it.
	switchSignInOff(t, p, route)
	for id, want := range map[string]bool{route: true, hand: false} {
		resp, body := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/routes/"+id,
			p.asAdmin(t, p.f.adminA, p.f.orgA, ""), "")
		var r ProxyRoute
		if err := json.Unmarshal([]byte(body), &r); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("get route: %d %s %v", resp.StatusCode, body, err)
		}
		if r.RequireAuth != want {
			t.Errorf("GET route require_auth = %t, want %t", r.RequireAuth, want)
		}
	}
	resp, list := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/routes?limit=100",
		p.asAdmin(t, p.f.adminA, p.f.orgA, ""), "")
	var page struct {
		Routes []ProxyRoute `json:"routes"`
	}
	if err := json.Unmarshal([]byte(list), &page); err != nil || len(page.Routes) < 2 {
		t.Fatalf("list: %d %v %s", resp.StatusCode, err, list)
	}
	for _, r := range page.Routes {
		if r.ID == route && !r.RequireAuth {
			t.Errorf("the list says the published route asks for no sign-in")
		}
		if r.ID == hand && r.RequireAuth {
			t.Errorf("the list says the hand-made route asks for sign-in")
		}
	}
	resp, over := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/overview",
		p.asAdmin(t, p.f.adminA, p.f.orgA, ""), "")
	var o AccessOverviewResponse
	if err := json.Unmarshal([]byte(over), &o); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("overview: %d %v %s", resp.StatusCode, err, over)
	}
	if o.Summary.MissingAuth != 1 {
		t.Errorf("overview missing_auth = %d, want 1 (the hand-made route only)", o.Summary.MissingAuth)
	}
	if code, body := put(route, `{"description":"renamed"}`); code != http.StatusOK || stored(route) != "true" {
		t.Errorf("saving a published route with sign-in stored off: %d %s (stored %s), want it written on", code, body, stored(route))
	}
}

func TestTheDoctorNamesAPublishedRouteWithSignInStoredOff(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host, route, _, _ := boundRoute(t, p, upstream.srv.URL, "doctored")
	_, hand := handMadeRoute(t, p, upstream.srv.URL, "doctored-hand", "")
	switchSignInOff(t, p, hand)
	reported := func() map[string]Finding {
		t.Helper()
		findings, err := p.svc.detectRouteTileDrift(p.f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]Finding{}
		for _, f := range findings {
			if strings.Contains(f.Detail, "stored with sign-in off") {
				out[f.Subject] = f
			}
		}
		return out
	}
	if got := reported(); len(got) != 0 {
		t.Errorf("reported with sign-in on: %+v", got)
	}
	switchSignInOff(t, p, route)
	got := reported()
	if f, ok := got[route]; !ok || f.Safe || !strings.Contains(f.Detail, host) {
		t.Errorf("published route with sign-in off: %+v, want one unsafe finding naming %s", got, host)
	}
	if _, ok := got[hand]; ok {
		t.Errorf("a hand-made route is reported")
	}
}

// No connection without a session exists on a published route, whatever its row
// says about sign-in.
func TestNoAnonymousConnectionStaysOpenOnAPublishedRoute(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serveWith(t, f.db, &config.Config{Environment: "production"}), newLiveUpstream(t))

	open, openHost := p.route("anon-kept")
	f.liveExec(t, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, open)
	stays := p.stream(openHost, "", "/events")

	marked, markedHost := p.route("anon-marked")
	f.liveExec(t, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, marked)
	events := p.stream(markedHost, "", "/events")
	events.flowing()
	f.liveExec(t, `UPDATE proxy_routes SET requires_application = true WHERE id = $1::uuid`, marked)
	expectCut(t, events)

	resp, err := p.request(markedHost, "", "/events?tag=refused")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Errorf("a new connection without a session on a published route: %d, want refused", resp.StatusCode)
	}
	stays.flowing()
}

// A pool-backed published route reaches its pool through forward-auth, whatever
// its row says about sign-in.
func TestAPoolBackedPublishedRouteAsksAtTheEdge(t *testing.T) {
	f := newAdminGateFixture(t)
	var pool string
	if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO upstream_pools (org_id, name) VALUES ($1::uuid, $2) RETURNING id::text`,
		f.orgA, "web-"+f.suffix).Scan(&pool); err != nil {
		t.Fatal(err)
	}
	f.liveExec(t, `INSERT INTO upstream_pool_members (pool_id, org_id, host, port) VALUES ($1::uuid, $2::uuid, '10.0.0.1', 8080)`, pool, f.orgA)
	route := func(name string, marked bool) string {
		t.Helper()
		var id string
		if err := f.db.Pool.QueryRow(f.ctx, `
			INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth, requires_application, upstream_pool_id)
			VALUES ($1::uuid, $2, $3, 'http://10.0.0.9:8080', false, $4, $5::uuid) RETURNING id::text`,
			f.orgA, name+"-"+f.suffix, "https://"+name+"-"+f.suffix+".example.test", marked, pool).Scan(&id); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
		return id
	}
	published, public := route("published", true), route("public", false)
	api := &fakeAPISIX{}
	const decide = "http://access-service:8007/api/v1/access/auth/decide"
	rec := NewAPISIXReconciler(f.db, zap.NewNop(), api, NewBrowZerTargetManager(f.db, zap.NewNop(), ""),
		APISIXRouteOpts("127.0.0.1:8445", 8095, nil, decide))
	if err := rec.Reconcile(context.Background()); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if body := string(api.put["oidx-route-"+published]); !strings.Contains(body, `"forward-auth"`) {
		t.Errorf("the published route reaches its pool without forward-auth: %s", body)
	}
	if _, ok := api.put["oidx-route-"+published+"-auth"]; !ok {
		t.Errorf("the published route has no sign-in route on its host; PUT %v", keys(api.put))
	}
	if body := string(api.put["oidx-route-"+public]); body == "" || strings.Contains(body, `"forward-auth"`) {
		t.Errorf("the hand-made public route: %s, want it rendered without forward-auth", body)
	}
}
