package access

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// PUBLISHING AN APPLICATION AGAIN KEEPS WHAT THE OPERATOR SET.
//
// The publish paths used to delete the route and the application of the host and
// insert new ones: every assignment was lost and every restriction on the route
// went back to the permissive default. A publish of an application that already
// has its route now updates that route in place, and a host that anything else
// holds is refused.

// restrictRoute sets the restrictions an operator sets on a published route.
func restrictRoute(t *testing.T, p *proxyFlow, route string) {
	t.Helper()
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		UPDATE proxy_routes SET allowed_roles = '["staff"]', allowed_groups = '["g-kept"]',
		       policy_ids = '["p-kept"]', posture_check_ids = '["pc-kept"]', inline_policy = 'kept == true',
		       require_device_trust = true, allowed_countries = '["TR"]', max_risk_score = 40,
		       idle_timeout = 111, absolute_timeout = 2222, cors_allowed_origins = '["https://o.example.test"]',
		       cors_preflight_mode = 'proxy', custom_headers = '{"X-Kept":"1"}', priority = 7
		 WHERE id = $1::uuid`, route); err != nil {
		t.Fatalf("restrict route: %v", err)
	}
}

// openableRoute lifts the restrictions a test request cannot satisfy (device,
// country, risk), leaving the rest, so the assigned person can be let through.
func openableRoute(t *testing.T, p *proxyFlow, route string) {
	t.Helper()
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		UPDATE proxy_routes SET require_device_trust = false, allowed_countries = '[]', max_risk_score = 100,
		       allowed_groups = '[]', policy_ids = '[]', posture_check_ids = '[]', inline_policy = ''
		 WHERE id = $1::uuid`, route); err != nil {
		t.Fatalf("relax route: %v", err)
	}
}

func rowsOf(t *testing.T, p *proxyFlow, route string) (routeRow, appRow, assigned string) {
	t.Helper()
	routeRow = scalarText(t, p, `SELECT COALESCE((SELECT (to_jsonb(r) - 'updated_at')::text FROM proxy_routes r WHERE id = $1::uuid), '')`, route)
	appRow = scalarText(t, p, `SELECT COALESCE((SELECT (to_jsonb(a) - 'updated_at')::text FROM applications a WHERE route_id = $1::uuid), '')`, route)
	assigned = scalarText(t, p, `
		SELECT COALESCE(string_agg(x, ',' ORDER BY x), '') FROM (
			SELECT 'u:'||u.user_id::text x FROM user_application_assignments u JOIN applications a ON a.id = u.application_id WHERE a.route_id = $1::uuid
			UNION ALL
			SELECT 'g:'||g.group_id::text FROM group_application_assignments g JOIN applications a ON a.id = g.application_id WHERE a.route_id = $1::uuid) s`, route)
	return
}

func assignGroup(t *testing.T, p *proxyFlow, app string) {
	t.Helper()
	group := scalarText(t, p, `INSERT INTO groups (name, org_id) VALUES ($1, $2::uuid) RETURNING id::text`,
		"g-republish-"+app, p.f.orgA)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		INSERT INTO group_application_assignments (group_id, application_id, org_id)
		VALUES ($1::uuid, $2::uuid, $3::uuid)`, group, app, p.f.orgA); err != nil {
		t.Fatalf("assign group: %v", err)
	}
}

// publishedAndRestricted publishes a new application on host through kind,
// assigns userA and a group, and restricts the route.
func publishedAndRestricted(t *testing.T, p *proxyFlow, kind, name, target, host string) (appID, route string) {
	t.Helper()
	appID = seedPublishedApp(t, p, p.f.orgA, name+"-"+p.f.suffix, target, host, "/")
	status, body := p.publishAs(t, kind, appID, p.f.adminA, p.f.orgA, "", host, "/")
	if status != http.StatusOK {
		t.Fatalf("first %s: %d %s", kind, status, body)
	}
	if msg, _ := decodeJSON(t, body)["message"].(string); !strings.Contains(msg, "Nobody is assigned yet") && !strings.Contains(msg, "not enforced") {
		t.Errorf("first %s answers %q, want it to say nobody is assigned yet", kind, msg)
	}
	route = routeOn(t, p, host)
	app := scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
	assignUser(t, p, p.f.userA, app)
	assignGroup(t, p, app)
	restrictRoute(t, p, route)
	return appID, route
}

func TestPublishingAnAppAgainKeepsItsRouteAssignmentsAndRestrictions(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	for _, kind := range []string{"publish-app", "publish", "consolidate"} {
		t.Run(kind, func(t *testing.T) {
			host := p.routeHost("keep-" + kind)
			appID, route := publishedAndRestricted(t, p, kind, "keep-"+kind, upstream.srv.URL, host)
			beforeRoute, beforeApp, beforeAssigned := rowsOf(t, p, route)

			status, body := p.publishAs(t, kind, appID, p.f.adminA, p.f.orgA, "", host, "/")
			if status != http.StatusOK {
				t.Fatalf("second %s: %d %s", kind, status, body)
			}
			if got := routeOn(t, p, host); got != route {
				t.Fatalf("%s again left route %q on the host, want %q", kind, got, route)
			}
			afterRoute, afterApp, afterAssigned := rowsOf(t, p, route)
			if afterRoute != beforeRoute {
				t.Errorf("%s again changed the route:\n was %s\n now %s", kind, beforeRoute, afterRoute)
			}
			if afterApp != beforeApp {
				t.Errorf("%s again changed the application:\n was %s\n now %s", kind, beforeApp, afterApp)
			}
			if afterAssigned != beforeAssigned || beforeAssigned == "" {
				t.Errorf("%s again changed the assignments: %q, was %q", kind, afterAssigned, beforeAssigned)
			}
			if msg, _ := decodeJSON(t, body)["message"].(string); !strings.Contains(msg, "1 person and 1 group remain assigned") {
				t.Errorf("%s again answers %q, want who remains assigned", kind, msg)
			}
			openableRoute(t, p, route)
			setEnforcement(p, true)
			if r := p.get(t, host, "/", p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host), nil); r.status != http.StatusOK {
				t.Errorf("%s again, the assigned person: %d %s, want 200", kind, r.status, r.body)
			}
			setEnforcement(p, false)
		})
	}
}

// An operator's own switches survive a publish that does not name them.
func TestPublishingAgainKeepsADisabledRouteDisabledAndItsHostHeaderChoice(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("switches")
	appID := seedPublishedApp(t, p, p.f.orgA, "switches-"+p.f.suffix, upstream.srv.URL, host, "/ui")
	path := "/api/v1/access/apps/" + appID + "/publish-app"
	send := func(body string) {
		t.Helper()
		resp, out := p.send(t, http.MethodPost, proxyFlowDomain, path, p.asAdmin(t, p.f.adminA, p.f.orgA, ""), body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("publish %s: %d %s", body, resp.StatusCode, out)
		}
	}
	send(`{"public_host":"` + host + `","preserve_host":false}`)
	route := routeOn(t, p, host)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET enabled = false WHERE id = $1::uuid`, route); err != nil {
		t.Fatal(err)
	}
	// Nothing in the body: the host, the landing path and the Host header
	// choice are the ones the application already has.
	send(`{}`)
	if got := scalarText(t, p, `SELECT concat_ws(' ', from_url, enabled::text, preserve_host::text) FROM proxy_routes WHERE id = $1::uuid`, route); got != "https://"+host+" false false" {
		t.Errorf("after an empty publish the route is %q", got)
	}
	if got := scalarText(t, p, `SELECT base_url FROM applications WHERE route_id = $1::uuid`, route); got != "https://"+host+"/ui" {
		t.Errorf("tile %q, want the landing path kept", got)
	}
	send(`{"preserve_host":true,"landing_path":"/new"}`)
	if got := scalarText(t, p, `SELECT preserve_host::text FROM proxy_routes WHERE id = $1::uuid`, route); got != "true" {
		t.Errorf("preserve_host %s after a publish that names it", got)
	}
	if got := scalarText(t, p, `SELECT base_url FROM applications WHERE route_id = $1::uuid`, route); got != "https://"+host+"/new" {
		t.Errorf("tile %q, want the new landing path", got)
	}
}

func TestPublishingAnAppOnANewHostMovesItsRoute(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	for _, kind := range []string{"publish-app", "publish", "consolidate"} {
		t.Run(kind, func(t *testing.T) {
			oldHost, newHost := p.routeHost("old-"+kind), p.routeHost("new-"+kind)
			appID, route := publishedAndRestricted(t, p, kind, "move-"+kind, upstream.srv.URL, oldHost)
			_, _, beforeAssigned := rowsOf(t, p, route)
			app := scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
			if kind == "consolidate" {
				// consolidate publishes on the host the application record names.
				if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE published_apps SET public_host = $1 WHERE id = $2::uuid`, newHost, appID); err != nil {
					t.Fatal(err)
				}
			}
			var status int
			var body string
			if kind == "publish" {
				resp, out := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/apps/"+appID+"/publish",
					p.asAdmin(t, p.f.adminA, p.f.orgA, ""), `{"path_ids":[],"from_url_prefix":"`+newHost+`"}`)
				status, body = resp.StatusCode, out
			} else {
				status, body = p.publishAs(t, kind, appID, p.f.adminA, p.f.orgA, "", newHost, "/")
			}
			if status != http.StatusOK {
				t.Fatalf("%s on the new host: %d %s", kind, status, body)
			}
			if got := routeOn(t, p, newHost); got != route {
				t.Fatalf("the new host is served by %q, want the route %q", got, route)
			}
			if got := routeOn(t, p, oldHost); got != "" {
				t.Errorf("the old host is still served, by %q", got)
			}
			_, _, afterAssigned := rowsOf(t, p, route)
			if afterAssigned != beforeAssigned {
				t.Errorf("the move changed the assignments: %q, was %q", afterAssigned, beforeAssigned)
			}
			if got := scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route); got != app {
				t.Errorf("the move changed the application id")
			}
			if got := scalarText(t, p, `SELECT concat_ws(' ', max_risk_score::text, require_device_trust::text, allowed_countries::text) FROM proxy_routes WHERE id = $1::uuid`, route); got != `40 true ["TR"]` {
				t.Errorf("the move changed the restrictions: %s", got)
			}
		})
	}
}

func TestPublishingOntoAHostSomethingElseHoldsIsRefused(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	for _, kind := range []string{"publish-app", "publish", "consolidate"} {
		t.Run(kind, func(t *testing.T) {
			// Held by another application's route.
			host := p.routeHost("held-" + kind)
			_, route := publishedAndRestricted(t, p, "publish-app", "holder-"+kind, upstream.srv.URL, host)
			beforeRoute, beforeApp, beforeAssigned := rowsOf(t, p, route)
			other := seedPublishedApp(t, p, p.f.orgA, "intruder-"+kind+"-"+p.f.suffix, upstream.srv.URL, host, "/")
			status, body := p.publishAs(t, kind, other, p.f.adminA, p.f.orgA, "", host, "/")
			if status != http.StatusConflict || !strings.Contains(body, "holder-"+kind+"-"+p.f.suffix) {
				t.Fatalf("%s onto another application's host: %d %s, want 409 naming it", kind, status, body)
			}
			afterRoute, afterApp, afterAssigned := rowsOf(t, p, route)
			if afterRoute != beforeRoute || afterApp != beforeApp || afterAssigned != beforeAssigned {
				t.Errorf("the refused %s changed the holder:\n%s\n%s\n%s", kind, afterRoute, afterApp, afterAssigned)
			}

			// Held by a hand-made route.
			manual := p.routeHost("manual-" + kind)
			resp, out := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/routes", p.asAdmin(t, p.f.adminA, p.f.orgA, ""),
				`{"name":"manual-`+kind+"-"+p.f.suffix+`","from_url":"https://`+manual+`","to_url":"`+upstream.srv.URL+`","require_auth":true}`)
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("create the route: %d %s", resp.StatusCode, out)
			}
			hand := routeOn(t, p, manual)
			beforeRoute, _, _ = rowsOf(t, p, hand)
			other = seedPublishedApp(t, p, p.f.orgA, "onto-manual-"+kind+"-"+p.f.suffix, upstream.srv.URL, manual, "/")
			status, body = p.publishAs(t, kind, other, p.f.adminA, p.f.orgA, "", manual, "/")
			if status != http.StatusConflict || !strings.Contains(body, "manual-"+kind+"-"+p.f.suffix) {
				t.Fatalf("%s onto a hand-made route's host: %d %s, want 409 naming it", kind, status, body)
			}
			if afterRoute, _, _ = rowsOf(t, p, hand); afterRoute != beforeRoute {
				t.Errorf("the refused %s changed the hand-made route", kind)
			}
		})
	}
}

// seedPathRoute is a route of the legacy per-path publish: one per discovered
// path, linked from discovered_paths, with its own application.
func seedPathRoute(t *testing.T, p *proxyFlow, appID, name, host, path, target string, enabled bool) (route, app string) {
	t.Helper()
	route = scalarText(t, p, `
		INSERT INTO proxy_routes (name, from_url, to_url, require_auth, enabled, org_id, requires_application)
		VALUES ($1, $2, $3, true, $4, $5::uuid, true) RETURNING id::text`,
		name, "https://"+host+path, target, enabled, p.f.orgA)
	app = scalarText(t, p, `
		INSERT INTO applications (client_id, name, type, protocol, base_url, redirect_uris, enabled, route_id, org_id)
		VALUES ($1, $2, 'proxy', 'proxy', $3, '{}', true, $4::uuid, $5::uuid) RETURNING id::text`,
		"proxy-app-"+route, name, "https://"+host+path, route, p.f.orgA)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		INSERT INTO discovered_paths (app_id, path, classification, published, route_id, org_id)
		VALUES ($1::uuid, $2, 'protected', true, $3::uuid, $4::uuid)`, appID, path, route, p.f.orgA); err != nil {
		t.Fatalf("seed path: %v", err)
	}
	return route, app
}

func TestConsolidationKeepsAssignmentsAndRestrictionsOrRefuses(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	cases := []struct {
		name string
		// what the second, disabled, path route carries
		second func(t *testing.T, route, app string)
		refuse bool
	}{
		{"nothing to lose", func(*testing.T, string, string) {}, false},
		{"second route has an assignment", func(t *testing.T, _, app string) { assignUser(t, p, p.f.operatorA, app) }, true},
		{"second route has a restriction of its own", func(t *testing.T, route, _ string) {
			if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET allowed_countries = '["DE"]' WHERE id = $1::uuid`, route); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"second route has a condition on its application", func(t *testing.T, _, app string) {
			if _, err := p.f.db.Pool.Exec(p.f.ctx, `INSERT INTO resource_conditions (application_id, org_id, require_device_trust) VALUES ($1::uuid, $2::uuid, true)`, app, p.f.orgA); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"second route has an all-default condition row", func(t *testing.T, _, app string) {
			if _, err := p.f.db.Pool.Exec(p.f.ctx, `INSERT INTO resource_conditions (application_id, org_id) VALUES ($1::uuid, $2::uuid)`, app, p.f.orgA); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"second route has the same restrictions", func(t *testing.T, route, _ string) { restrictRoute(t, p, route) }, false},
		{"second route requires a reason", func(t *testing.T, route, _ string) {
			if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET require_justification = true WHERE id = $1::uuid`, route); err != nil {
				t.Fatal(err)
			}
		}, true},
		{"both routes require the same reason", func(t *testing.T, route, _ string) {
			restrictRoute(t, p, route)
			if _, err := p.f.db.Pool.Exec(p.f.ctx, `
				UPDATE proxy_routes SET require_justification = true
				 WHERE from_url LIKE (SELECT regexp_replace(from_url, '/two$', '/%') FROM proxy_routes WHERE id = $1::uuid)`, route); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := p.routeHost("legacy" + string(rune('a'+i)))
			name := "legacy-" + string(rune('a'+i)) + "-" + p.f.suffix
			appID := seedPublishedApp(t, p, p.f.orgA, name, upstream.srv.URL, host, "/")
			first, firstApp := seedPathRoute(t, p, appID, name+"/one", host, "/one", upstream.srv.URL, true)
			assignUser(t, p, p.f.userA, firstApp)
			restrictRoute(t, p, first)
			second, secondApp := seedPathRoute(t, p, appID, name+"/two", host, "/two", upstream.srv.URL, false)
			tc.second(t, second, secondApp)
			beforeFirst, _, _ := rowsOf(t, p, first)
			beforeSecond, _, _ := rowsOf(t, p, second)

			status, body := p.publishAs(t, "consolidate", appID, p.f.adminA, p.f.orgA, "", host, "/")
			if tc.refuse {
				if status != http.StatusConflict || !strings.Contains(body, name+"/two") {
					t.Fatalf("consolidate: %d %s, want 409 naming the route that would be lost", status, body)
				}
				if got, _, _ := rowsOf(t, p, second); got != beforeSecond {
					t.Errorf("the refused consolidation changed the second route")
				}
				if got, _, _ := rowsOf(t, p, first); got != beforeFirst {
					t.Errorf("the refused consolidation changed the serving route")
				}
				return
			}
			if status != http.StatusOK {
				t.Fatalf("consolidate: %d %s", status, body)
			}
			if got := routeOn(t, p, host); got != first {
				t.Fatalf("the consolidated host is served by %q, want the kept route %q", got, first)
			}
			if got := scalarText(t, p, `SELECT concat_ws(' ', from_url, max_risk_score::text) FROM proxy_routes WHERE id = $1::uuid`, first); got != "https://"+host+" 40" {
				t.Errorf("kept route: %s", got)
			}
			if got := scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, first); got != firstApp {
				t.Errorf("the kept route's application changed")
			}
			if n := countOf(t, p, `SELECT COUNT(*) FROM user_application_assignments WHERE application_id = $1::uuid`, firstApp); n != 1 {
				t.Errorf("assignments of the kept application: %d, want 1", n)
			}
			if n := countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE id = $1::uuid`, second); n != 0 {
				t.Errorf("the superseded path route is still there")
			}
		})
	}
}

// A consolidated host route asks for sign-in when any route it replaces did, or
// when it was a path route: a public path does not open the whole application.
func TestConsolidationDoesNotWidenAPublicPathToTheHost(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	setPublic := func(t *testing.T, route string) {
		t.Helper()
		if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, route); err != nil {
			t.Fatal(err)
		}
	}
	consolidate := func(t *testing.T, appID, host string) {
		t.Helper()
		if status, body := p.publishAs(t, "consolidate", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
			t.Fatalf("consolidate: %d %s", status, body)
		}
	}
	requireAuth := func(t *testing.T, host string) string {
		t.Helper()
		return scalarText(t, p, `SELECT require_auth::text FROM proxy_routes WHERE id = $1::uuid`, routeOn(t, p, host))
	}
	for _, tc := range []struct {
		name      string
		protected bool // a second, protected path route exists
	}{{"public and protected path", true}, {"one public path", false}} {
		t.Run(tc.name, func(t *testing.T) {
			label := "public-one"
			if tc.protected {
				label = "public-two"
			}
			host := p.routeHost(label)
			appID := seedPublishedApp(t, p, p.f.orgA, label+"-"+p.f.suffix, upstream.srv.URL, host, "/")
			public, _ := seedPathRoute(t, p, appID, label+"-"+p.f.suffix+"/public", host, "/public", upstream.srv.URL, true)
			setPublic(t, public)
			if tc.protected {
				seedPathRoute(t, p, appID, label+"-"+p.f.suffix+"/admin", host, "/admin", upstream.srv.URL, false)
			}
			consolidate(t, appID, host)
			if got := requireAuth(t, host); got != "true" {
				t.Errorf("require_auth of the consolidated route = %s, want true", got)
			}
			if r := p.get(t, host, "/admin", "", http.Header{"Accept": {"text/html"}}); r.status != http.StatusFound {
				t.Errorf("anonymous /admin: %d %s, want the redirect to sign in", r.status, r.body)
			}
		})
	}
	// A published route asks for sign-in whatever its row said before.
	t.Run("a host route with sign-in switched off asks again", func(t *testing.T) {
		host := p.routeHost("public-host")
		appID := seedPublishedApp(t, p, p.f.orgA, "public-host-"+p.f.suffix, upstream.srv.URL, host, "/")
		consolidate(t, appID, host)
		setPublic(t, routeOn(t, p, host))
		consolidate(t, appID, host)
		if got := requireAuth(t, host); got != "true" {
			t.Errorf("require_auth = %s, want true", got)
		}
	})
}

// Sign-in on a published application's host sends a return address the
// access-proxy client holds. With a port in the Host it does not: 443 is the
// only browser port sign-in works on.
func TestSignInOnAPublishedHostReturnsToARegisteredAddressOnlyWithoutAPort(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("callback")
	appID := seedPublishedApp(t, p, p.f.orgA, "callback-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("publish: %d %s", status, body)
	}
	// What the edge sets on a request it terminated TLS for.
	edge := http.Header{"Accept": {"text/html"}, "X-Forwarded-Proto": {"https"}}
	registered := func(asked string) (string, bool) {
		t.Helper()
		r := p.get(t, asked, "/", "", edge)
		if r.status != http.StatusFound {
			t.Fatalf("%s without a session: %d %s", asked, r.status, r.body)
		}
		step, err := url.Parse(r.location)
		if err != nil {
			t.Fatalf("%s: %q", asked, r.location)
		}
		login := p.get(t, asked, step.RequestURI(), "", edge)
		to, err := url.Parse(login.location)
		if err != nil || to.Query().Get("redirect_uri") == "" {
			t.Fatalf("%s: sign-in sends %q", asked, login.location)
		}
		uri := to.Query().Get("redirect_uri")
		return uri, countOf(t, p, `SELECT COUNT(*) FROM oauth_clients WHERE client_id = 'access-proxy' AND redirect_uris @> to_jsonb($1::text)`, uri) > 0
	}
	if uri, ok := registered(host); !ok {
		t.Errorf("sign-in on %s returns to %q, which the access-proxy client does not hold", host, uri)
	}
	if uri, ok := registered(host + ":8443"); ok {
		t.Errorf("sign-in on a port returns to %q, which is registered; 443 is the documented only port", uri)
	}
}
