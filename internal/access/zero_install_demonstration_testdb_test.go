package access

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/organization"
	"github.com/openidx/openidx/internal/portal"
)

// THE DEMONSTRATION OF THE ZERO-INSTALL PATH
// (docs/plans/2026-12-23-proxy-path-hardening-plan.md, section 1, item 2).
//
// One install, one chain of steps, each asserting what is allowed, what is
// refused and what the application saw:
//
//  1. an administrator publishes an application;
//  2. the person assigned to it opens it;
//  3. a signed-in person who is not assigned is refused;
//  4. the kill switch ends the person's session and open connections within
//     five seconds, and nobody else's;
//  5. a request carrying a person's cookie from another published
//     application's page is refused.
//
// The service is cmd/access-service's: HostHandler over the service router with
// main.go's middleware order (accessMainChain), in production, on a listener
// built the way main.go builds it (server.NewHTTP with ApplyListenerLimits),
// with the live-cut subscriber main.go starts. Publishing, assigning, sign-in
// and the kill switch go through their HTTP endpoints. ACCESS_ASSIGNMENT_ENFORCE
// is on. ACCESS_REQUEST_BARRIER is set to enforce for the whole run because the
// default is observe, which records what step 5 refuses and lets it through.
//
// Where it departs from a running install: the OAuth service is the sign-in
// tests' stand-in (it answers the code exchange; no credential is typed), the
// assignment endpoint is identity-service's portal router mounted here behind
// the same bearer and tenant middleware, the listener speaks plain HTTP (TLS
// ends at the edge in front of an install, and the edge itself is not here),
// and the admission, tracing, access-log, rate-limit and metrics middleware of
// main.go are left out, as accessMainChain says.
//
// Run it with:
//
//	scripts/db-suite.sh internal/access
func TestTheZeroInstallPathDemonstration(t *testing.T) {
	d := newZeroInstall(t)
	for _, step := range []struct {
		name string
		run  func(*testing.T)
	}{
		{"1_an_administrator_publishes_the_application", d.publishTheApplication},
		{"2_the_assigned_person_opens_it", d.theAssignedPersonOpensIt},
		{"3_a_person_who_is_not_assigned_is_refused", d.anUnassignedPersonIsRefused},
		{"4_the_kill_switch_ends_the_session_and_open_connections", d.theKillSwitchEndsIt},
		{"5_another_applications_page_cannot_use_the_cookie", d.anotherApplicationsPageIsRefused},
	} {
		// Each step stands on the one before it.
		if !t.Run(step.name, step.run) {
			t.FailNow()
		}
	}
}

const ledgerPage = "<h1>Payroll ledger</h1>"

// demoApp is the published application: an upstream with a page, an event
// stream and a WebSocket (newLiveUpstream's handlers) that records what reaches
// it.
type demoApp struct {
	live *liveUpstream
	srv  *httptest.Server
	mu   sync.Mutex
	seen []*http.Request
}

func newDemoApp(t *testing.T) *demoApp {
	t.Helper()
	a := &demoApp{live: newLiveUpstream(t)}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.seen = append(a.seen, r.Clone(context.Background()))
		a.mu.Unlock()
		if r.URL.Path == "/events" || r.URL.Path == "/ws" {
			a.live.srv.Config.Handler.ServeHTTP(w, r)
			return
		}
		_, _ = io.WriteString(w, ledgerPage)
	}))
	t.Cleanup(func() { a.srv.CloseClientConnections(); a.srv.Close() })
	return a
}

func (a *demoApp) count() int { a.mu.Lock(); defer a.mu.Unlock(); return len(a.seen) }

func (a *demoApp) last(t *testing.T) *http.Request {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.seen) == 0 {
		t.Fatal("the application received nothing")
	}
	return a.seen[len(a.seen)-1]
}

// zeroInstall is the one install the steps share.
type zeroInstall struct {
	p          *proxyFlow
	identity   http.Handler // identity-service's portal routes
	app        *demoApp
	host       string
	person     *http.Cookie // assigned; step 4 cuts them
	colleague  *http.Cookie // assigned; nothing is taken from them
	colleagueM string
}

func newZeroInstall(t *testing.T) *zeroInstall {
	t.Helper()
	p := newProxyFlow(t)
	p.svc.config.AccessRequestBarrier = barrierEnforce
	setEnforcement(p, true)
	// The listener of main.go, with its timeouts.
	p.restartListener(t, 30*time.Second, 60*time.Second, false)
	// The replica list is shared by whoever uses this Redis. An entry another
	// test's service left behind would be reported by the kill switch as a
	// replica that did not answer, and this install has one replica.
	ctx, cancel := context.WithCancel(context.Background())
	if err := p.svc.cutRedis().Del(ctx, liveReplicasKey).Err(); err != nil {
		t.Fatalf("clear the replica list: %v", err)
	}
	p.svc.StartLiveCutSubscriber(ctx)
	t.Cleanup(func() {
		cancel()
		// Leave the list before the Redis client closes, so that the next run
		// does not find this replica.
		deadline := time.Now().Add(cutDeadline)
		for time.Now().Before(deadline) {
			if p.svc.cutRedis().ZScore(context.Background(), liveReplicasKey, p.svc.live.replicaID()).Err() != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	gin.SetMode(gin.TestMode)
	lookup := organization.NewOrgLookup(organization.NewService(p.f.db, p.svc.redis, p.svc.config, zap.NewNop()))
	identity := gin.New()
	portal.RegisterRoutes(identity.Group("/api/v1/identity",
		middleware.AuthWithAPIKey(p.svc.config.OAuthJWKSURL, nil),
		middleware.TenantResolver(lookup, middleware.TenantResolverConfig{
			DefaultOrgFallback: true, DefaultOrgID: middleware.DefaultOrgID, Logger: zap.NewNop(),
		})), portal.NewService(p.f.db, zap.NewNop()))

	d := &zeroInstall{p: p, identity: identity, app: newDemoApp(t), colleagueM: "super-a@example.test"}
	d.host = p.routeHost("app")
	return d
}

// publish registers an application and publishes it on host through the
// publish API, and returns the id of the application people are assigned to.
func (d *zeroInstall) publish(t *testing.T, name, target, host string) string {
	t.Helper()
	p := d.p
	admin := p.asAdmin(t, p.f.adminA, p.f.orgA, "")
	resp, body := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/apps", admin,
		`{"name":"`+name+"-"+p.f.suffix+`","target_url":"`+target+`"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register %s: %d %s", name, resp.StatusCode, body)
	}
	id, _ := decodeJSON(t, body)["id"].(string)
	resp, body = p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/apps/"+id+"/publish-app", admin,
		`{"public_host":"`+host+`"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("publish %s: %d %s", name, resp.StatusCode, body)
	}
	route := routeOn(t, p, host)
	if route == "" {
		t.Fatalf("publish %s: no enabled route serves %s", name, host)
	}
	return scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
}

// assign is the console's "Manage access" call, made by user with roles.
func (d *zeroInstall) assign(t *testing.T, application, principal, user, role string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identity/portal/applications/"+application+"/assignments",
		strings.NewReader(`{"principal_type":"user","principal_id":"`+principal+`"}`))
	req.Header = d.p.asAdmin(t, user, d.p.f.orgA, "", role)
	w := httptest.NewRecorder()
	d.identity.ServeHTTP(w, req)
	return w.Code
}

func (d *zeroInstall) publishTheApplication(t *testing.T) {
	p := d.p
	before := p.get(t, d.host, "/", "", nil)
	if before.status == http.StatusOK || d.app.count() != 0 {
		t.Fatalf("before publishing: %d, application reached %d times", before.status, d.app.count())
	}

	// Refused: a person who is not an administrator publishes nothing.
	resp, body := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/apps",
		p.asAdmin(t, p.f.userA, p.f.orgA, "", "staff"),
		`{"name":"mine-`+p.f.suffix+`","target_url":"`+d.app.srv.URL+`"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("registering an application without the admin role: %d %s, want 403", resp.StatusCode, body)
	}

	application := d.publish(t, "ledger", d.app.srv.URL, d.host)

	// Published, nobody signed in: a browser is sent to sign in on this host.
	r := p.get(t, d.host, "/", "", nil)
	if r.status != http.StatusFound || !strings.HasPrefix(r.location, "/access/.auth/login?") || d.app.count() != 0 {
		t.Fatalf("published, signed out: %d to %q, application reached %d times", r.status, r.location, d.app.count())
	}

	// Assigning is an administrator's: then the two people of this story.
	if code := d.assign(t, application, p.f.userA, p.f.operatorA, "staff"); code != http.StatusForbidden {
		t.Fatalf("assigning without the admin role: %d, want 403", code)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM user_application_assignments WHERE application_id = $1::uuid`, application); n != 0 {
		t.Fatalf("a refused assignment left %d rows", n)
	}
	for _, user := range []string{p.f.userA, p.f.superA} {
		if code := d.assign(t, application, user, p.f.adminA, "admin"); code != http.StatusCreated {
			t.Fatalf("assign %s: %d, want 201", user, code)
		}
	}
}

// signInOn signs user in on host as a browser does, from the redirect the
// application's address answers with, and checks both cookies of the way.
func (d *zeroInstall) signInOn(t *testing.T, host, user, email string) *http.Cookie {
	t.Helper()
	p := d.p
	p.issuer.as(user, email, "staff")
	first := p.get(t, host, "/", "", nil)
	login := p.get(t, host, first.location, "", nil)
	authorize, err := url.Parse(login.location)
	if login.status != http.StatusFound || err != nil || authorize.Query().Get("state") == "" {
		t.Fatalf("sign-in on %s: %d %q", host, login.status, login.location)
	}
	state := authorize.Query().Get("state")
	pre := cookieNamed(login.cookies, hostLoginName)
	if pre == nil || !pre.HttpOnly || !pre.Secure || pre.SameSite != http.SameSiteLaxMode || pre.Path != "/" || pre.Domain != "" {
		t.Fatalf("pre-login cookie %+v, want %s, HttpOnly, Secure, Lax, Path=/ and no Domain", pre, hostLoginName)
	}
	// Refused: the callback in a browser that did not start the sign-in.
	if got := p.callbackWith(t, host, state, ""); got.status != http.StatusBadRequest || len(got.cookies) != 0 {
		t.Fatalf("callback without the pre-login cookie: %d, cookies %v; want 400 and none", got.status, got.cookies)
	}
	done := p.callbackWith(t, host, state, signedIn(pre))
	ck := cookieNamed(done.cookies, hostSessionName)
	if done.status != http.StatusFound || done.location != "/" || ck == nil {
		t.Fatalf("callback on %s: %d to %q %s", host, done.status, done.location, done.body)
	}
	if !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.Domain != "" {
		t.Fatalf("session cookie %+v, want HttpOnly, Secure, Lax, Path=/ and no Domain", ck)
	}
	return ck
}

func (d *zeroInstall) theAssignedPersonOpensIt(t *testing.T) {
	p := d.p
	d.person = d.signInOn(t, d.host, p.f.userA, "user-a@example.test")

	cookies := "theme=dark; " + signedIn(d.person) + "; " + hostLoginName + "=x; openidx_sso=y; __Host-openidx_sso=z"
	got := p.get(t, d.host, "/", cookies, http.Header{"X-Forwarded-User": {"somebody-else"}})
	if got.status != http.StatusOK || got.body != ledgerPage {
		t.Fatalf("the assigned person: %d %q, want the application's page", got.status, got.body)
	}
	seen := d.app.last(t)
	if u, m := seen.Header.Get("X-Forwarded-User"), seen.Header.Get("X-Forwarded-Email"); u != p.f.userA || m != "user-a@example.test" {
		t.Errorf("the application was told user %q email %q", u, m)
	}
	if c := strings.Join(seen.Header.Values("Cookie"), "; "); c != "theme=dark" {
		t.Errorf("the application received Cookie %q, want its own cookie and none of OpenIDX's", c)
	}
}

// fetch is the header set of a script of host's own page.
func fetch(host string) http.Header {
	return http.Header{"Accept": {"application/json"}, "Sec-Fetch-Site": {"same-origin"},
		"Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Dest": {"empty"}, "Origin": {"https://" + host}}
}

func (d *zeroInstall) anUnassignedPersonIsRefused(t *testing.T) {
	p := d.p
	stranger := d.signInOn(t, d.host, p.f.operatorA, "operator-a@example.test")
	before := d.app.count()

	resp, page := p.send(t, http.MethodGet, d.host, "/", http.Header{"Cookie": {signedIn(stranger)}}, "")
	if resp.StatusCode != http.StatusForbidden || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(page, "You are not assigned to this application.") || strings.Contains(page, ledgerPage) {
		t.Errorf("an unassigned person's navigation: %d %s %q, want the 403 refusal page",
			resp.StatusCode, resp.Header.Get("Content-Type"), page)
	}
	h := fetch(d.host)
	h.Set("Cookie", signedIn(stranger))
	resp, body := p.send(t, http.MethodGet, d.host, "/", h, "")
	if resp.StatusCode != http.StatusForbidden || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") ||
		!strings.Contains(body, "not assigned to this application") {
		t.Errorf("an unassigned person's fetch: %d %s, want 403 JSON", resp.StatusCode, body)
	}
	if d.app.count() != before {
		t.Errorf("the application received a refused request")
	}
	// Allowed, at the same moment: the assigned person.
	if got := p.get(t, d.host, "/", signedIn(d.person), nil); got.status != http.StatusOK || d.app.count() != before+1 {
		t.Errorf("the assigned person beside them: %d", got.status)
	}
}

// socket opens a WebSocket as the application's page on origin does in a
// browser, and returns the live connection, or the status that refused it.
func (d *zeroInstall) socket(t *testing.T, lp *liveProxy, ck *http.Cookie, origin, site string) (*liveConnection, int) {
	t.Helper()
	tag := nextTag()
	h := http.Header{"Cookie": {signedIn(ck)}, "Origin": {origin}, "Sec-Fetch-Site": {site}}
	dialer := &websocket.Dialer{NetDialContext: lp.dial, HandshakeTimeout: cutDeadline}
	ws, resp, err := dialer.Dial("ws://"+d.host+"/ws?tag="+tag, h)
	if err != nil {
		if resp == nil {
			t.Fatalf("websocket: %v", err)
		}
		return nil, resp.StatusCode
	}
	t.Cleanup(func() { ws.Close() })
	c := lp.newConnection("websocket "+d.host, tag)
	c.ws = ws
	go func() {
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				c.end(err)
				return
			}
			c.got()
		}
	}()
	go func() {
		for {
			select {
			case <-c.over:
				return
			case <-time.After(250 * time.Millisecond):
			}
			if c.send("hello") != nil {
				return
			}
		}
	}()
	return c, http.StatusSwitchingProtocols
}

func (d *zeroInstall) theKillSwitchEndsIt(t *testing.T) {
	p := d.p
	d.colleague = d.signInOn(t, d.host, p.f.superA, d.colleagueM)
	lp := &liveProxy{t: t, f: p.f, srv: p.srv, upstream: d.app.live}
	open := func(ck *http.Cookie) (*liveConnection, *liveConnection) {
		ws, code := d.socket(t, lp, ck, "https://"+d.host, "same-origin")
		if ws == nil {
			t.Fatalf("websocket: refused with %d", code)
		}
		return lp.stream(d.host, ck.Value, "/events"), ws
	}
	events, ws := open(d.person)
	theirEvents, theirWS := open(d.colleague)
	for _, c := range []*liveConnection{events, ws, theirEvents, theirWS} {
		c.flowing()
	}

	kill := "/api/v1/access/users/" + p.f.userA + "/kill-switch"
	// Refused: the colleague, no administrator, cuts nobody.
	resp, body := p.send(t, http.MethodPost, proxyFlowDomain, kill,
		p.asAdmin(t, p.f.superA, p.f.orgA, "", "staff"), `{"reason":"not mine to press"}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("kill switch without the admin role: %d %s, want 403", resp.StatusCode, body)
	}
	events.flowing()
	ws.flowing()

	pressed := time.Now()
	resp, body = p.send(t, http.MethodPost, proxyFlowDomain, kill,
		p.asAdmin(t, p.f.adminA, p.f.orgA, ""), `{"reason":"demonstration"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("kill switch: %d %s", resp.StatusCode, body)
	}
	expectCut(t, events, ws)
	if took := time.Since(pressed); took > cutDeadline {
		t.Errorf("the cut took %s from the press, want at most %s", took, cutDeadline)
	}
	answer := decodeJSON(t, body)
	if closed, _ := answer["open_connections_closed"].(float64); closed != 2 {
		t.Errorf("open_connections_closed = %v, want the stream and the WebSocket", answer["open_connections_closed"])
	}
	if missed, ok := answer["open_connections_not_reached"].([]any); !ok || len(missed) != 0 {
		t.Errorf("open_connections_not_reached = %v, want empty", answer["open_connections_not_reached"])
	}

	before := d.app.count()
	resp, page := p.send(t, http.MethodGet, d.host, "/", http.Header{"Cookie": {signedIn(d.person)}}, "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(page, "Sign in again") || strings.Contains(page, ledgerPage) {
		t.Errorf("the cut person's next navigation: %d %q, want 401 and the sign-in-again page", resp.StatusCode, page)
	}
	if d.app.count() != before {
		t.Errorf("the application was reached with the cut session")
	}

	// Allowed: the colleague's connections and session are as they were.
	theirEvents.flowing()
	theirWS.flowing()
	if got := p.get(t, d.host, "/", signedIn(d.colleague), nil); got.status != http.StatusOK || got.body != ledgerPage {
		t.Errorf("the colleague after the cut: %d %q", got.status, got.body)
	}
}

func (d *zeroInstall) anotherApplicationsPageIsRefused(t *testing.T) {
	p := d.p
	other := newRecordingUpstream(t)
	otherHost := p.routeHost("other-app")
	d.publish(t, "wiki", other.srv.URL, otherHost)
	otherPage := "https://" + otherHost

	post := func(site, origin string) (*http.Response, string) {
		t.Helper()
		return p.send(t, http.MethodPost, d.host, "/transfer", http.Header{
			"Cookie": {signedIn(d.colleague)}, "Sec-Fetch-Site": {site}, "Origin": {origin},
			"Sec-Fetch-Mode": {"cors"}, "Sec-Fetch-Dest": {"empty"}, "Accept": {"application/json"},
		}, "amount=1")
	}
	before := d.app.count()
	if resp, body := post("same-site", otherPage); resp.StatusCode != http.StatusForbidden || d.app.count() != before {
		t.Errorf("a POST from the other application's page: %d %s, application reached %d times; want 403 and none",
			resp.StatusCode, body, d.app.count()-before)
	}
	resp, body := post("same-origin", "https://"+d.host)
	if resp.StatusCode != http.StatusOK || d.app.count() != before+1 {
		t.Fatalf("the application's own POST: %d %s", resp.StatusCode, body)
	}
	if seen := d.app.last(t); seen.Method != http.MethodPost || seen.URL.Path != "/transfer" {
		t.Errorf("the application received %s %s", seen.Method, seen.URL.Path)
	}

	// A script's GET with the cookie: the older origin check looks only at
	// writes, so this one is the barrier's alone, in enforce mode.
	before = d.app.count()
	h := fetch(d.host)
	h.Set("Cookie", signedIn(d.colleague))
	h.Set("Sec-Fetch-Site", "same-site")
	h.Set("Origin", otherPage)
	if resp, body := p.send(t, http.MethodGet, d.host, "/", h, ""); resp.StatusCode != http.StatusForbidden || d.app.count() != before {
		t.Errorf("a GET fetched by the other application's page: %d %s, want 403 and nothing forwarded", resp.StatusCode, body)
	}
	if got := p.get(t, d.host, "/", signedIn(d.colleague), fetch(d.host)); got.status != http.StatusOK {
		t.Errorf("the application's own fetch: %d", got.status)
	}

	// The same for a WebSocket, which a browser lets any page open.
	lp := &liveProxy{t: t, f: p.f, srv: p.srv, upstream: d.app.live}
	before = d.app.count()
	if _, code := d.socket(t, lp, d.colleague, otherPage, "same-site"); code != http.StatusForbidden || d.app.count() != before {
		t.Errorf("a WebSocket from the other application's page: %d, want 403 and nothing forwarded", code)
	}
	if ws, code := d.socket(t, lp, d.colleague, "https://"+d.host, "same-origin"); ws == nil {
		t.Errorf("the application's own WebSocket: %d", code)
	} else {
		ws.flowing()
	}

	// Allowed: a link on the other application's page works.
	got := p.get(t, d.host, "/", signedIn(d.colleague), http.Header{"Sec-Fetch-Site": {"same-site"},
		"Sec-Fetch-Mode": {"navigate"}, "Sec-Fetch-Dest": {"document"}, "Referer": {otherPage + "/"}})
	if got.status != http.StatusOK || got.body != ledgerPage {
		t.Errorf("a link from the other application: %d %q, want the page", got.status, got.body)
	}
}
