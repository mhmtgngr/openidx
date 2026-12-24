package access

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/appaccess"
	"github.com/openidx/openidx/internal/common/config"
)

// ASSIGNMENT BINDS A PUBLISHED ROUTE ON EVERY INSTALL.
//
// A route a publish path made (requires_application) admits the people assigned
// to its application and nobody else, whatever ACCESS_ASSIGNMENT_ENFORCE says.
// The flag keeps its meaning for every other route. Every test here runs with
// the flag off.

// boundRoute publishes a host through publish-app, assigns userA to it and
// returns the host, the route, the application and the publish answer.
func boundRoute(t *testing.T, p *proxyFlow, upstream, name string) (host, route, app, answer string) {
	t.Helper()
	host = p.routeHost(name)
	appID := seedPublishedApp(t, p, p.f.orgA, name+"-"+p.f.suffix, upstream, host, "/")
	status, answer := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/")
	if status != http.StatusOK {
		t.Fatalf("publish %s: %d %s", host, status, answer)
	}
	route = routeOn(t, p, host)
	app = scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
	assignUser(t, p, p.f.userA, app)
	return host, route, app, answer
}

// forwardAuth asks the forward-auth hook about a request for host.
func (p *proxyFlow) forwardAuth(t *testing.T, host, cookie string) (int, string) {
	t.Helper()
	h := http.Header{
		"Authorization":    {"Bearer " + p.issuer.bearer(t, p.f.operatorA, p.f.orgA, "staff")},
		"Cookie":           {cookie},
		"X-Forwarded-Host": {host},
		"X-Forwarded-Uri":  {"/"},
	}
	resp, body := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide", h, "")
	return resp.StatusCode, body
}

// handMadeRoute creates a route through the route API, which does not mark it.
func handMadeRoute(t *testing.T, p *proxyFlow, upstream, name, extra string) (host, route string) {
	t.Helper()
	host = p.routeHost(name)
	resp, body := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/routes", p.asAdmin(t, p.f.adminA, p.f.orgA, ""),
		`{"name":"`+name+`-`+p.f.suffix+`","from_url":"https://`+host+`","to_url":"`+upstream+`","require_auth":true`+extra+`}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route %s: %d %s", name, resp.StatusCode, body)
	}
	return host, routeOn(t, p, host)
}

// seedServiceToken gives a new service account a key and admits it to route.
func (p *proxyFlow) seedServiceToken(t *testing.T, route string) (raw, account string) {
	t.Helper()
	account = scalarText(t, p, `INSERT INTO service_accounts (name, org_id, status) VALUES ($1, $2::uuid, 'active') RETURNING id::text`,
		"etl-"+route, p.f.orgA)
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	raw = "oidx_" + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	p.f.liveExec(t, `INSERT INTO api_keys (name, key_prefix, key_hash, service_account_id, scopes, status, org_id)
		VALUES ('k', $1, $2, $3::uuid, '{}', 'active', $4::uuid)`, raw[:12], hex.EncodeToString(sum[:]), account, p.f.orgA)
	p.f.liveExec(t, `INSERT INTO proxy_route_service_accounts (route_id, service_account_id, org_id) VALUES ($1::uuid, $2::uuid, $3::uuid)`,
		route, account, p.f.orgA)
	return raw, account
}

// linkApplication links an application to a route, as the console does.
func linkApplication(t *testing.T, p *proxyFlow, route string) string {
	t.Helper()
	return scalarText(t, p, `INSERT INTO applications (client_id, name, type, protocol, enabled, route_id, org_id)
		VALUES ($1, $1, 'web', 'oidc', true, $2::uuid, $3::uuid) RETURNING id::text`, "linked-"+route, route, p.f.orgA)
}

func TestAPublishedAppAdmitsOnlyAssignedPeopleWithTheFlagOff(t *testing.T) {
	p := newProxyFlow(t)
	setEnforcement(p, false)
	upstream := newRecordingUpstream(t)
	host, route, app, answer := boundRoute(t, p, upstream.srv.URL, "bound")

	if !strings.Contains(answer, "Nobody is assigned yet") || strings.Contains(answer, "every signed-in user") {
		t.Errorf("the publish answer does not say who can open the app: %s", answer)
	}

	assigned := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	unassigned := p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", host)
	if r := p.get(t, host, "/", assigned, nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Fatalf("an assigned user: %d %s (upstream %d), want 200", r.status, r.body, upstream.count())
	}
	if r := p.get(t, host, "/", unassigned, nil); r.status != http.StatusForbidden || !strings.Contains(r.body, "not assigned to this application") {
		t.Errorf("an unassigned user: %d %s, want 403 not assigned", r.status, r.body)
	}
	if upstream.count() != 1 {
		t.Errorf("the upstream received a refused request")
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM unified_audit_events WHERE event_type = $1 AND details->>'application_id' = $2`,
		appaccess.EventTypeDenied, app); n < 1 {
		t.Errorf("the refusal left no %s record", appaccess.EventTypeDenied)
	}
	if code, body := p.forwardAuth(t, host, assigned); code != http.StatusOK {
		t.Errorf("forward-auth, assigned user: %d %s, want 200", code, body)
	}
	if code, body := p.forwardAuth(t, host, unassigned); code != http.StatusForbidden || !strings.Contains(body, "not assigned") {
		t.Errorf("forward-auth, unassigned user: %d %s, want 403 not assigned", code, body)
	}

	// The explain endpoint answers what the proxy will do.
	for user, want := range map[string]string{p.f.userA: `"allowed":true`, p.f.operatorA: `"allowed":false`} {
		resp, body := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/decisions/explain?user="+user+"&app="+app,
			p.asAdmin(t, p.f.adminA, p.f.orgA, ""), "")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("explain for %s: %d %s, want %s", user, resp.StatusCode, body, want)
		}
	}

	// A service token is not a person, whatever the flag says.
	key, _ := p.seedServiceToken(t, route)
	resp, body := p.send(t, http.MethodGet, host, "/", http.Header{"Authorization": {"Bearer " + key}}, "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "service_token_route_needs_a_person") {
		t.Errorf("a service token on a published route: %d %s, want 403", resp.StatusCode, body)
	}
}

func TestAPublishedRouteWithoutAnApplicationAdmitsNobodyWithTheFlagOff(t *testing.T) {
	p := newProxyFlow(t)
	setEnforcement(p, false)
	upstream := newRecordingUpstream(t)
	host, _, app, _ := boundRoute(t, p, upstream.srv.URL, "orphaned")
	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM applications WHERE id = $1::uuid`, app); err != nil {
		t.Fatal(err)
	}
	setEnforcement(p, false)
	if r := p.get(t, host, "/", cookie, http.Header{"Accept": {"application/json"}}); r.status != http.StatusForbidden || !strings.Contains(r.body, "no_application") {
		t.Errorf("proxy: %d %s, want 403 no_application", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusForbidden || !strings.Contains(body, "no_application") {
		t.Errorf("forward-auth: %d %s, want 403 no_application", code, body)
	}
	if upstream.count() != 0 {
		t.Errorf("a route with no application reached the upstream")
	}
}

func TestAFailedApplicationLookupRefusesWhereAssignmentBinds(t *testing.T) {
	p := newProxyFlow(t)
	setEnforcement(p, false)
	upstream := newRecordingUpstream(t)
	host, _, _, _ := boundRoute(t, p, upstream.srv.URL, "unreadable")
	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	plain, _ := handMadeRoute(t, p, upstream.srv.URL, "unreadable-plain", "")
	plainCookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", plain)

	// The lookup of a route's application reads applications.org_id; nothing
	// that finds the route or the session does.
	rename := func(from, to string) {
		t.Helper()
		if _, err := p.f.db.Pool.Exec(p.f.ctx, `ALTER TABLE applications RENAME COLUMN `+from+` TO `+to); err != nil {
			t.Fatalf("rename %s: %v", from, err)
		}
	}
	rename("org_id", "org_id_unreadable")
	t.Cleanup(func() { rename("org_id_unreadable", "org_id") })

	setEnforcement(p, false)
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, "access could not be verified") {
		t.Errorf("proxy, published route: %d %s, want 503", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusServiceUnavailable {
		t.Errorf("forward-auth, published route: %d %s, want 503", code, body)
	}
	if upstream.count() != 0 {
		t.Errorf("a request nothing could be decided about was forwarded")
	}
	// Where assignment does not bind, the route's own rules decide, as before.
	if r := p.get(t, plain, "/", plainCookie, nil); r.status != http.StatusOK {
		t.Errorf("hand-made route, flag off: %d %s, want 200", r.status, r.body)
	}
	// And under the flag the same failure refuses it.
	setEnforcement(p, true)
	if r := p.get(t, plain, "/", plainCookie, nil); r.status != http.StatusServiceUnavailable {
		t.Errorf("hand-made route, flag on: %d %s, want 503", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, plain, plainCookie); code != http.StatusServiceUnavailable {
		t.Errorf("forward-auth, hand-made route, flag on: %d %s, want 503", code, body)
	}
}

func TestAHandMadeRouteKeepsItsRulesWithTheFlagOff(t *testing.T) {
	p := newProxyFlow(t)
	setEnforcement(p, false)
	upstream := newRecordingUpstream(t)
	host, route := handMadeRoute(t, p, upstream.srv.URL, "handmade", "")
	app := linkApplication(t, p, route)
	cookie := p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", host)
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusOK {
		t.Fatalf("an unassigned user on a hand-made route: %d %s, want 200", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusOK {
		t.Errorf("forward-auth: %d %s, want 200", code, body)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM unified_audit_events WHERE event_type = $1 AND details->>'application_id' = $2`,
		appaccess.EventTypeWouldDeny, app); n < 1 {
		t.Errorf("no %s record", appaccess.EventTypeWouldDeny)
	}

	gated, gatedRoute := handMadeRoute(t, p, upstream.srv.URL, "handmade-roles", `,"allowed_roles":["ops-only"]`)
	assignUser(t, p, p.f.operatorA, linkApplication(t, p, gatedRoute))
	if r := p.get(t, gated, "/", p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", gated), http.Header{"Accept": {"application/json"}}); r.status != http.StatusForbidden || !strings.Contains(r.body, "insufficient permissions") {
		t.Errorf("a role the user lacks: %d %s, want 403 insufficient permissions", r.status, r.body)
	}

	// The same route once it carries the mark: a decision cached while it did
	// not bind must not answer for it now.
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET requires_application = true WHERE id = $1::uuid`, route); err != nil {
		t.Fatal(err)
	}
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusForbidden {
		t.Errorf("the marked route, an unassigned user: %d %s, want 403", r.status, r.body)
	}
}

func TestTheDoctorNamesAPublishedRouteNobodyIsAssignedTo(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	_, route, app, _ := boundRoute(t, p, upstream.srv.URL, "empty")
	reported := func() bool {
		t.Helper()
		findings, err := p.svc.detectRouteTileDrift(p.f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range findings {
			if f.Subject == route && strings.Contains(f.Detail, "nobody is assigned") {
				if f.Safe {
					t.Errorf("an unassigned application is not something the doctor repairs: %+v", f)
				}
				return true
			}
		}
		return false
	}
	if reported() {
		t.Errorf("a route with an assigned person is reported")
	}
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM user_application_assignments WHERE application_id = $1::uuid`, app); err != nil {
		t.Fatal(err)
	}
	if !reported() {
		t.Errorf("a published route nobody is assigned to is not reported")
	}
}

// Losing the assignment ends an open connection on a published route with the
// flag off; a hand-made route's connection stays.
func TestLosingTheAssignmentEndsAPublishedRoutesConnectionWithTheFlagOff(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serveWith(t, f.db, &config.Config{Environment: "production"}), newLiveUpstream(t))
	app := func(route string, assigned ...string) string {
		t.Helper()
		var id string
		if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO applications (client_id, name, type, protocol, enabled, route_id, org_id)
			VALUES ($1, $1, 'proxy', 'proxy', true, $2::uuid, $3::uuid) RETURNING id::text`,
			"bound-"+route, route, f.orgA).Scan(&id); err != nil {
			t.Fatalf("seed application: %v", err)
		}
		for _, u := range assigned {
			f.liveExec(t, `INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1::uuid, $2::uuid, $3::uuid)`, u, id, f.orgA)
		}
		return id
	}
	route, host := p.route("bound")
	f.liveExec(t, `UPDATE proxy_routes SET requires_application = true WHERE id = $1::uuid`, route)
	appID := app(route, f.userA, f.superA)
	removed := p.stream(host, p.session(f.userA, route).token, "/events")
	stays := p.stream(host, p.session(f.superA, route).token, "/events")

	plainRoute, plainHost := p.route("plain")
	app(plainRoute)
	plain := p.stream(plainHost, p.session(f.userA, plainRoute).token, "/events")

	time.Sleep(3500 * time.Millisecond)
	removed.flowing()
	f.liveExec(t, `DELETE FROM user_application_assignments WHERE user_id = $1::uuid AND application_id = $2::uuid`, f.userA, appID)
	expectCut(t, removed)
	stays.flowing()
	plain.flowing()
}

// With the flag off the route's own conditions ruled a published route before
// assignment bound there, and they still do: binding adds the application's
// verdict and takes none of the route's away. The application's conditions row
// is a copy taken once, so it does not stand in for them.
func TestAPublishedRouteKeepsItsOwnConditionsWithTheFlagOff(t *testing.T) {
	p := newProxyFlow(t)
	setEnforcement(p, false)
	upstream := newRecordingUpstream(t)
	host, route, app, _ := boundRoute(t, p, upstream.srv.URL, "conditioned")
	p.f.liveExec(t, `INSERT INTO resource_conditions (application_id, org_id) VALUES ($1::uuid, $2::uuid)
		ON CONFLICT (application_id) DO NOTHING`, app, p.f.orgA)
	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Fatalf("an assigned user, no route condition: %d %s, want 200", r.status, r.body)
	}
	p.f.liveExec(t, `UPDATE proxy_routes SET require_device_trust = true WHERE id = $1::uuid`, route)
	if r := p.get(t, host, "/", cookie, http.Header{"Accept": {"application/json"}}); r.status != http.StatusForbidden || !strings.Contains(r.body, "device is not trusted") {
		t.Errorf("proxy, untrusted device on a route that requires trust: %d %s, want 403", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusForbidden || !strings.Contains(body, "device is not trusted") {
		t.Errorf("forward-auth: %d %s, want 403 device is not trusted", code, body)
	}
	if upstream.count() != 1 {
		t.Errorf("the upstream received a refused request")
	}
}

// An evaluation that fails is not an admission: where assignment binds by the
// route's mark alone, the request is answered 503.
func TestAFailedEvaluationRefusesAPublishedRouteWithTheFlagOff(t *testing.T) {
	p := newProxyFlow(t)
	setEnforcement(p, false)
	upstream := newRecordingUpstream(t)
	host, _, _, _ := boundRoute(t, p, upstream.srv.URL, "unevaluable")
	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	plain, plainRoute := handMadeRoute(t, p, upstream.srv.URL, "unevaluable-plain", "")
	linkApplication(t, p, plainRoute)
	plainCookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", plain)

	// Only the evaluation reads the application's conditions; the lookup of a
	// route's application does not.
	rename := func(from, to string) {
		t.Helper()
		if _, err := p.f.db.Pool.Exec(p.f.ctx, `ALTER TABLE resource_conditions RENAME COLUMN `+from+` TO `+to); err != nil {
			t.Fatalf("rename %s: %v", from, err)
		}
	}
	rename("require_step_up", "require_step_up_unreadable")
	t.Cleanup(func() { rename("require_step_up_unreadable", "require_step_up") })

	setEnforcement(p, false)
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, "access could not be verified") {
		t.Errorf("proxy, published route: %d %s, want 503", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusServiceUnavailable {
		t.Errorf("forward-auth, published route: %d %s, want 503", code, body)
	}
	if upstream.count() != 0 {
		t.Errorf("a request nothing could be decided about was forwarded")
	}
	if r := p.get(t, plain, "/", plainCookie, nil); r.status != http.StatusOK {
		t.Errorf("hand-made route, flag off: %d %s, want 200", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, plain, plainCookie); code != http.StatusOK {
		t.Errorf("forward-auth, hand-made route, flag off: %d %s, want 200", code, body)
	}
}
