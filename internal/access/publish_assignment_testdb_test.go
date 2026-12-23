package access

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/appaccess"
)

// A PUBLISHED APP IS DECIDED BY ITS APPLICATION, AND EVERY PUBLISH PATH
// WRITES THAT APPLICATION.
//
// The three publish paths (publish-app, publish, consolidate) create the host
// route and its application in one transaction, so a route the publish paths
// made is never left with nobody to decide it. Under enforcement the route
// admits the people assigned to its application and nobody else; with no
// enabled application it admits nobody. The harness builds the Service
// without a health engine, so these tests prove the publish path itself wrote
// the link, not a heal that runs later.

// seedPublishedApp inserts a published app of org, public at host, whose
// landing page is landing.
func seedPublishedApp(t *testing.T, p *proxyFlow, org, name, target, host, landing string) string {
	t.Helper()
	var id string
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `
		INSERT INTO published_apps (name, target_url, org_id, public_host, landing_path)
		VALUES ($1, $2, $3::uuid, $4, $5) RETURNING id::text`,
		name, target, org, host, landing).Scan(&id); err != nil {
		t.Fatalf("seed published app %s: %v", name, err)
	}
	return id
}

// publishAs publishes app appID through path kind as an administrator of org
// (slug names the organization's slug, "" for the default one). host and
// landing are sent to publish-app; the other two paths read them from the
// published app record, which the caller seeded.
func (p *proxyFlow) publishAs(t *testing.T, kind, appID, admin, org, slug, host, landing string) (int, string) {
	t.Helper()
	var path, body string
	switch kind {
	case "publish-app":
		path = "/api/v1/access/apps/" + appID + "/publish-app"
		body = `{"public_host":"` + host + `","landing_path":"` + landing + `"}`
	case "publish":
		path = "/api/v1/access/apps/" + appID + "/publish"
		body = `{"path_ids":[]}`
	case "consolidate":
		path = "/api/v1/access/apps/" + appID + "/consolidate"
		body = `{}`
	default:
		t.Fatalf("unknown publish path %q", kind)
	}
	resp, out := p.send(t, http.MethodPost, proxyFlowDomain, path, p.asAdmin(t, admin, org, slug), body)
	return resp.StatusCode, out
}

// scalarText reads one text value; "" when the query finds no row.
func scalarText(t *testing.T, p *proxyFlow, q string, args ...any) string {
	t.Helper()
	var v string
	if err := p.f.db.Pool.QueryRow(p.f.ctx, q, args...).Scan(&v); err != nil {
		t.Fatalf("(%s): %v", q, err)
	}
	return v
}

// countOf runs a COUNT query.
func countOf(t *testing.T, p *proxyFlow, q string, args ...any) int {
	t.Helper()
	var n int
	if err := p.f.db.Pool.QueryRow(p.f.ctx, q, args...).Scan(&n); err != nil {
		t.Fatalf("(%s): %v", q, err)
	}
	return n
}

// routeOn is the id of the enabled route that serves host, or "".
func routeOn(t *testing.T, p *proxyFlow, host string) string {
	t.Helper()
	return scalarText(t, p, `SELECT COALESCE((SELECT id::text FROM proxy_routes WHERE from_url = $1 AND enabled LIMIT 1), '')`,
		"https://"+host)
}

// assignUser gives user a row on application app, as the console does.
func assignUser(t *testing.T, p *proxyFlow, user, app string) {
	t.Helper()
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		INSERT INTO user_application_assignments (user_id, application_id, org_id)
		VALUES ($1::uuid, $2::uuid, $3::uuid)`, user, app, p.f.orgA); err != nil {
		t.Fatalf("assign %s to %s: %v", user, app, err)
	}
}

// proxyCookieAs signs user in on host and returns the proxy cookie the
// browser sends back.
func (p *proxyFlow) proxyCookieAs(t *testing.T, user, email, host string) string {
	t.Helper()
	p.issuer.as(user, email, "staff")
	ck, _ := p.signIn(t, host, "/")
	return signedIn(ck)
}

// setEnforcement switches assignment enforcement and forgets the decisions the
// proxy cached under the old setting (the caches live 30 seconds).
func setEnforcement(p *proxyFlow, on bool) {
	p.svc.config.AccessAssignmentEnforce = on
	p.svc.routeAppCache.Range(func(k, _ any) bool { p.svc.routeAppCache.Delete(k); return true })
	p.svc.assignCache.Range(func(k, _ any) bool { p.svc.assignCache.Delete(k); return true })
}

// refusingApplicationInsert makes every write of a one-click or publish-path
// application fail, the way a database that refuses the row would.
func refusingApplicationInsert(t *testing.T, p *proxyFlow) {
	t.Helper()
	for _, stmt := range []string{
		`CREATE OR REPLACE FUNCTION refuse_publish_application() RETURNS trigger LANGUAGE plpgsql AS
		 $$ BEGIN RAISE EXCEPTION 'refused by the test'; END $$`,
		`DROP TRIGGER IF EXISTS refuse_publish_application ON applications`,
		`CREATE TRIGGER refuse_publish_application BEFORE INSERT ON applications
		 FOR EACH ROW WHEN (NEW.client_id LIKE 'proxy-app-%') EXECUTE FUNCTION refuse_publish_application()`,
	} {
		if _, err := p.f.db.Pool.Exec(p.f.ctx, stmt); err != nil {
			t.Fatalf("install the refusing trigger: %v", err)
		}
	}
}

func TestEveryPublishPathLinksTheRouteToItsApplication(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	cases := []struct {
		kind, landing, wantPath string
	}{
		{"publish-app", "/ui", "/ui"},
		{"publish", "/ui", "/ui"},
		{"consolidate", "/", "/"},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			host := p.routeHost("link-" + tc.kind)
			appID := seedPublishedApp(t, p, p.f.orgA, "link-"+tc.kind+"-"+p.f.suffix, upstream.srv.URL, host, tc.landing)
			status, body := p.publishAs(t, tc.kind, appID, p.f.adminA, p.f.orgA, "", host, tc.landing)
			if status != http.StatusOK {
				t.Fatalf("%s: %d %s", tc.kind, status, body)
			}
			route := routeOn(t, p, host)
			if route == "" {
				t.Fatalf("%s: no enabled route serves %s", tc.kind, host)
			}
			if n := countOf(t, p, `SELECT COUNT(*) FROM applications WHERE route_id = $1::uuid`, route); n != 1 {
				t.Fatalf("%s: %d applications are linked to the route, want exactly one", tc.kind, n)
			}
			var clientID, base, org string
			var enabled bool
			if err := p.f.db.Pool.QueryRow(p.f.ctx, `
				SELECT client_id, enabled, org_id::text, base_url FROM applications WHERE route_id = $1::uuid`,
				route).Scan(&clientID, &enabled, &org, &base); err != nil {
				t.Fatal(err)
			}
			if clientID != "proxy-app-"+route {
				t.Errorf("%s: client_id %q, want proxy-app-<route id>", tc.kind, clientID)
			}
			if !enabled || org != p.f.orgA {
				t.Errorf("%s: the application is enabled=%v in org %s, want enabled in the publisher's organization", tc.kind, enabled, org)
			}
			if want := "https://" + host + tc.wantPath; base != want {
				t.Errorf("%s: base_url %q, want %q (the landing path)", tc.kind, base, want)
			}
			if got := scalarText(t, p, `SELECT requires_application::text FROM proxy_routes WHERE id = $1::uuid`, route); got != "true" {
				t.Errorf("%s: requires_application=%s, want true", tc.kind, got)
			}
			if tc.kind == "publish-app" {
				if tile, _ := decodeJSON(t, body)["tile_id"].(string); tile != clientID {
					t.Errorf("the one-click response names tile %q, the application is %q", tile, clientID)
				}
			}

			// The other organization's administrator publishing the same host is
			// refused, and no application appears for that organization.
			otherApp := seedPublishedApp(t, p, p.f.orgB, "other-"+tc.kind+"-"+p.f.suffix, upstream.srv.URL, host, "/")
			status, body = p.publishAs(t, tc.kind, otherApp, p.f.adminB, p.f.orgB, "tenant-"+p.f.suffix, host, "/")
			if status != http.StatusConflict {
				t.Errorf("%s by another organization: %d %s, want 409", tc.kind, status, body)
			}
			if n := countOf(t, p, `SELECT COUNT(*) FROM applications WHERE org_id = $1::uuid AND route_id IS NOT NULL`, p.f.orgB); n != 0 {
				t.Errorf("%s by another organization left %d linked applications", tc.kind, n)
			}
			if routeOn(t, p, host) != route {
				t.Errorf("%s by another organization changed the route that serves the host", tc.kind)
			}
		})
	}
}

func TestAPublishedAppAdmitsOnlyThePeopleAssignedToIt(t *testing.T) {
	p := newProxyFlow(t)
	for _, kind := range []string{"publish-app", "publish", "consolidate"} {
		t.Run(kind, func(t *testing.T) {
			upstream := newRecordingUpstream(t)
			host := p.routeHost("assign-" + kind)
			appID := seedPublishedApp(t, p, p.f.orgA, "assign-"+kind+"-"+p.f.suffix, upstream.srv.URL, host, "/")
			if status, body := p.publishAs(t, kind, appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
				t.Fatalf("publish: %d %s", status, body)
			}
			route := routeOn(t, p, host)
			app := scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
			assignUser(t, p, p.f.userA, app)

			setEnforcement(p, true)
			assigned := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
			if r := p.get(t, host, "/", assigned, nil); r.status != http.StatusOK || upstream.count() != 1 {
				t.Fatalf("an assigned user: %d (upstream saw %d requests), want 200 and one request", r.status, upstream.count())
			}
			unassigned := p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", host)
			r := p.get(t, host, "/", unassigned, nil)
			if r.status != http.StatusForbidden || !strings.Contains(r.body, "not assigned to this application") {
				t.Fatalf("an unassigned user of the same organization: %d %s, want 403 not assigned", r.status, r.body)
			}
			if upstream.count() != 1 {
				t.Errorf("the upstream received the refused request")
			}
			if n := countOf(t, p, `SELECT COUNT(*) FROM unified_audit_events WHERE event_type = $1 AND details->>'application_id' = $2`,
				appaccess.EventTypeDenied, app); n < 1 {
				t.Errorf("the refusal left no %s record", appaccess.EventTypeDenied)
			}

			// Report mode: the same user gets through, and the record says who
			// would have been refused.
			setEnforcement(p, false)
			if r := p.get(t, host, "/", unassigned, nil); r.status != http.StatusOK {
				t.Fatalf("observe mode, unassigned user: %d %s, want 200", r.status, r.body)
			}
			if n := countOf(t, p, `SELECT COUNT(*) FROM unified_audit_events WHERE event_type = $1 AND details->>'application_id' = $2`,
				appaccess.EventTypeWouldDeny, app); n < 1 {
				t.Errorf("observe mode left no %s record", appaccess.EventTypeWouldDeny)
			}
		})
	}
}

func TestForwardAuthAdmitsOnlyThePeopleAssignedToAPublishedApp(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("forward-auth")
	appID := seedPublishedApp(t, p, p.f.orgA, "forward-auth-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("publish: %d %s", status, body)
	}
	assignUser(t, p, p.f.userA, scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, routeOn(t, p, host)))

	setEnforcement(p, true)
	decide := func(cookie string) (int, string) {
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
	if code, body := decide(p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)); code != http.StatusOK {
		t.Errorf("forward-auth, assigned user: %d %s, want 200", code, body)
	}
	if code, body := decide(p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", host)); code != http.StatusForbidden {
		t.Errorf("forward-auth, unassigned user: %d %s, want 403", code, body)
	}
}

func TestAPublishThatCannotWriteItsApplicationPublishesNothing(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("half-publish")
	appID := seedPublishedApp(t, p, p.f.orgA, "half-publish-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("first publish: %d %s", status, body)
	}
	route := routeOn(t, p, host)
	app := scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
	assignUser(t, p, p.f.userA, app)

	refusingApplicationInsert(t, p)
	status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/")
	if status != http.StatusInternalServerError {
		t.Fatalf("a publish that cannot write its application: %d %s, want 500", status, body)
	}
	if got := routeOn(t, p, host); got != route {
		t.Errorf("the failed publish replaced the route on the host: now %q, was %q", got, route)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE from_url = $1 AND enabled`, "https://"+host); n != 1 {
		t.Errorf("the host has %d enabled routes after the failed publish, want 1", n)
	}
	if got := scalarText(t, p, `SELECT COALESCE((SELECT id::text FROM applications WHERE route_id = $1::uuid), '')`, route); got != app {
		t.Errorf("the failed publish changed the application of the route: now %q, was %q", got, app)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM user_application_assignments WHERE application_id = $1::uuid`, app); n != 1 {
		t.Errorf("the failed publish changed the assignments: %d, want 1", n)
	}
	setEnforcement(p, true)
	if r := p.get(t, host, "/", p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host), nil); r.status != http.StatusOK {
		t.Errorf("the assigned user after the failed publish: %d %s, want 200", r.status, r.body)
	}
}

func TestAPublishedRouteWithoutItsApplicationAdmitsNobodyUnderEnforcement(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)

	// published publishes host through publish-app, assigns Alice, and returns the
	// route and application.
	published := func(name string) (host, route, app string) {
		t.Helper()
		host = p.routeHost(name)
		appID := seedPublishedApp(t, p, p.f.orgA, name+"-"+p.f.suffix, upstream.srv.URL, host, "/")
		if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
			t.Fatalf("publish %s: %d %s", host, status, body)
		}
		route = routeOn(t, p, host)
		app = scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
		assignUser(t, p, p.f.userA, app)
		return host, route, app
	}
	refusedWithoutApplication := func(what, host string) {
		t.Helper()
		for _, user := range []struct{ id, email string }{{p.f.userA, "user-a@example.test"}, {p.f.operatorA, "operator-a@example.test"}} {
			r := p.get(t, host, "/", p.proxyCookieAs(t, user.id, user.email, host), nil)
			if r.status != http.StatusForbidden || !strings.Contains(r.body, "no_application") {
				t.Errorf("%s, %s: %d %s, want 403 no_application", what, user.email, r.status, r.body)
			}
		}
	}

	// The application is deleted behind the published route.
	deleted, route, app := published("deleted")
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM applications WHERE id = $1::uuid`, app); err != nil {
		t.Fatal(err)
	}
	setEnforcement(p, true)
	before := upstream.count()
	refusedWithoutApplication("application deleted", deleted)
	if upstream.count() != before {
		t.Errorf("a route with no application reached the upstream")
	}
	if routeOn(t, p, deleted) != route {
		t.Errorf("the route changed while its application was deleted")
	}

	// The application is disabled.
	disabled, _, app := published("disabled")
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE applications SET enabled = false WHERE id = $1::uuid`, app); err != nil {
		t.Fatal(err)
	}
	setEnforcement(p, true)
	refusedWithoutApplication("application disabled", disabled)

	// The other side: a route the publish paths did not make keeps its own rules.
	generic := p.routeHost("generic-open")
	if resp, body := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/routes", p.asAdmin(t, p.f.adminA, p.f.orgA, ""),
		`{"name":"generic-open-`+p.f.suffix+`","from_url":"https://`+generic+`","to_url":"`+upstream.srv.URL+`","require_auth":true}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create the generic route: %d %s", resp.StatusCode, body)
	}
	setEnforcement(p, true)
	if r := p.get(t, generic, "/", p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", generic), nil); r.status != http.StatusOK {
		t.Errorf("a generic route with no roles, signed-in user: %d %s, want 200", r.status, r.body)
	}
	gated := p.routeHost("generic-roles")
	if resp, body := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/routes", p.asAdmin(t, p.f.adminA, p.f.orgA, ""),
		`{"name":"generic-roles-`+p.f.suffix+`","from_url":"https://`+gated+`","to_url":"`+upstream.srv.URL+`","require_auth":true,"allowed_roles":["ops-only"]}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create the role-gated route: %d %s", resp.StatusCode, body)
	}
	if r := p.get(t, gated, "/", p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", gated), nil); r.status != http.StatusForbidden || !strings.Contains(r.body, "insufficient permissions") {
		t.Errorf("a role-gated route the user lacks: %d %s, want 403 insufficient permissions", r.status, r.body)
	}

	// Observe mode: nothing is refused, as before.
	setEnforcement(p, false)
	if r := p.get(t, deleted, "/", p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", deleted), nil); r.status != http.StatusOK {
		t.Errorf("observe mode, route with no application: %d %s, want 200", r.status, r.body)
	}
}

func TestTheDoctorLinksAPublishedRouteAndKeepsItsTile(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("doctor")
	appID := seedPublishedApp(t, p, p.f.orgA, "doctor-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("publish: %d %s", status, body)
	}
	route := routeOn(t, p, host)
	app := scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)

	// The application is gone: the doctor reports the route.
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM applications WHERE id = $1::uuid`, app); err != nil {
		t.Fatal(err)
	}
	findings, err := p.svc.detectRouteTileDrift(p.f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	reported := false
	for _, f := range findings {
		if f.CheckID == "route-tile" && f.Subject == route && f.Status == "drift" {
			reported = true
		}
	}
	if !reported {
		t.Fatalf("the doctor does not report a published route whose application is missing: %+v", findings)
	}

	// Repaired: the link is back, and nobody is assigned to it.
	if err := p.svc.healRouteTile(p.f.ctx, route); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM applications WHERE route_id = $1::uuid AND enabled`, route); n != 1 {
		t.Fatalf("after the repair %d enabled applications link the route, want 1", n)
	}
	setEnforcement(p, true)
	if r := p.get(t, host, "/", p.proxyCookieAs(t, p.f.operatorA, "operator-a@example.test", host), nil); r.status != http.StatusForbidden {
		t.Errorf("after the repair an unassigned user: %d %s, want 403", r.status, r.body)
	}

	// A route that has its application keeps the tile the publish wrote.
	if _, err := p.f.db.Pool.Exec(p.f.ctx,
		`UPDATE applications SET description = 'Kept by the publish', base_url = $2 WHERE route_id = $1::uuid`,
		route, "https://"+host+"/ui"); err != nil {
		t.Fatal(err)
	}
	if err := p.svc.healRouteTile(p.f.ctx, route); err != nil {
		t.Fatalf("heal on a linked route: %v", err)
	}
	var desc, base string
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `SELECT description, base_url FROM applications WHERE route_id = $1::uuid`, route).Scan(&desc, &base); err != nil {
		t.Fatal(err)
	}
	if desc != "Kept by the publish" || base != "https://"+host+"/ui" {
		t.Errorf("a heal on a linked route rewrote the tile: description %q, base_url %q", desc, base)
	}

	// A write the database refuses is an error, not a silent repair.
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM applications WHERE route_id = $1::uuid`, route); err != nil {
		t.Fatal(err)
	}
	refusingApplicationInsert(t, p)
	if err := p.svc.healRouteTile(p.f.ctx, route); err == nil {
		t.Error("a repair whose write is refused returned no error")
	}
}

func TestRepublishingAnAppLeavesOneRouteWithOneApplication(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("republish")
	appID := seedPublishedApp(t, p, p.f.orgA, "republish-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("first publish: %d %s", status, body)
	}
	first := routeOn(t, p, host)
	assignUser(t, p, p.f.userA, scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, first))

	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("second publish: %d %s", status, body)
	}
	second := routeOn(t, p, host)
	if second == "" || second == first {
		t.Fatalf("the second publish left route %q on the host, want a new one", second)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE from_url = $1 AND enabled`, "https://"+host); n != 1 {
		t.Errorf("%d enabled routes serve the host, want 1", n)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM applications WHERE route_id = $1::uuid`, second); n != 1 {
		t.Errorf("%d applications link the new route, want 1", n)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM applications WHERE route_id = $1::uuid OR client_id = $2`, first, "proxy-app-"+first); n != 0 {
		t.Errorf("%d applications still point at the superseded route", n)
	}
	// Re-publishing resets who is assigned (migration 272 design, question 2 a):
	// a person is refused until an administrator assigns them again.
	setEnforcement(p, true)
	if r := p.get(t, host, "/", p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host), nil); r.status != http.StatusForbidden {
		t.Errorf("after a re-publish the previously assigned user: %d %s, want 403", r.status, r.body)
	}
}
