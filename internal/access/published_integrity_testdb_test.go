package access

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// PUBLISHED APPLICATION INTEGRITY.
//
// A published application is a route and the application that decides it. No
// path outside publishing may delete, re-enable or orphan either half.

// integrityPublish publishes a new application on its own host with
// publish-app and assigns userA to it.
func integrityPublish(t *testing.T, p *proxyFlow, name, target string) (appID, route, app, host string) {
	t.Helper()
	host = p.routeHost(name)
	appID = seedPublishedApp(t, p, p.f.orgA, name+"-"+p.f.suffix, target, host, "/")
	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("publish: %d %s", status, body)
	}
	route = routeOn(t, p, host)
	app = scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route)
	assignUser(t, p, p.f.userA, app)
	return appID, route, app, host
}

// opens reports the status userA's request on host gets, signed in afresh.
func opens(t *testing.T, p *proxyFlow, user, email, host string) int {
	t.Helper()
	setEnforcement(p, true)
	return p.get(t, host, "/", p.proxyCookieAs(t, user, email, host), nil).status
}

func editRoute(t *testing.T, p *proxyFlow, route, body string) {
	t.Helper()
	resp, out := p.send(t, http.MethodPut, proxyFlowDomain, "/api/v1/access/routes/"+route,
		p.asAdmin(t, p.f.adminA, p.f.orgA, ""), body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("edit route: %d %s", resp.StatusCode, out)
	}
}

// ---- enabling BrowZer on a service ----

const integrityZitiID = "svc-integrity"

// integrityBrowZer registers a Ziti service of orgA behind a controller stub
// and turns BrowZer on for the install.
func integrityBrowZer(t *testing.T, p *proxyFlow, service string) *zitiStub {
	t.Helper()
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		INSERT INTO ziti_services (ziti_id, name, host, port, org_id)
		VALUES ($1, $2, 'app.internal', 8080, $3::uuid)`, integrityZitiID+service, service, p.f.orgA); err != nil {
		t.Fatalf("seed ziti service: %v", err)
	}
	stub := newZitiStub(t)
	stub.ok("GET /edge/management/v1/services/"+integrityZitiID+service,
		`{"data":{"id":"x","name":"`+service+`","roleAttributes":[]}}`)
	stub.on("PATCH /edge/management/v1/services", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	p.svc.zitiProvider = newZitiProviderWith(zitiManagerAgainst(t, stub, p.f.db))
	p.svc.config.BrowZerEnabled = true
	return stub
}

// browzerise makes a route the service's BrowZer route, as publishing with the
// overlay does.
func browzerise(t *testing.T, p *proxyFlow, route, name, service string) {
	t.Helper()
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		UPDATE proxy_routes SET name = $2, ziti_enabled = true, browzer_enabled = true, ziti_service_name = $3
		 WHERE id = $1::uuid`, route, name, service); err != nil {
		t.Fatalf("browzerise: %v", err)
	}
}

func enableBrowZer(t *testing.T, p *proxyFlow, service string, body map[string]any) (int, string) {
	t.Helper()
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: p.f.orgA})
	w := call(t, p.svc, ctx, http.MethodPost, integrityZitiID+service, body, p.svc.handleEnableBrowZerOnService)
	return w.Code, w.Body.String()
}

func TestEnablingBrowZerRefusesToDeleteAPublishedApplicationsRoute(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	cases := []struct {
		name, mark string
		body       func(host string) map[string]any
		routeName  func(service string) string
	}{
		{"path", "published", func(string) map[string]any { return map[string]any{"path": "/pub"} },
			func(s string) string { return "published " + s }},
		{"domain", "published", func(h string) map[string]any { return map[string]any{"domain": "new-" + h} },
			func(s string) string { return "browzer-vhost-" + s }},
		// Neither mark of a publish, but people assigned to its application.
		{"assigned", "UPDATE proxy_routes SET requires_application = false, published_app_id = NULL WHERE id = $1::uuid",
			func(string) map[string]any { return map[string]any{"path": "/pub"} },
			func(s string) string { return "assigned " + s }},
		// No application and nobody assigned, but a restriction an operator set.
		{"restricted", `UPDATE proxy_routes SET requires_application = false, published_app_id = NULL, allowed_groups = '["g"]' WHERE id = $1::uuid`,
			func(string) map[string]any { return map[string]any{"path": "/pub"} },
			func(s string) string { return "restricted " + s }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := "svc-" + tc.name + "-" + p.f.suffix
			_, route, app, host := integrityPublish(t, p, "bz-"+tc.name, upstream.srv.URL)
			assignGroup(t, p, app)
			stub := integrityBrowZer(t, p, service)
			browzerise(t, p, route, tc.routeName(service), service)
			if tc.name == "restricted" {
				if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM applications WHERE id = $1::uuid`, app); err != nil {
					t.Fatal(err)
				}
			}
			if tc.mark != "published" {
				if _, err := p.f.db.Pool.Exec(p.f.ctx, tc.mark, route); err != nil {
					t.Fatal(err)
				}
			}
			beforeRoute, beforeApp, beforeAssigned := rowsOf(t, p, route)

			status, body := enableBrowZer(t, p, service, tc.body(host))
			if status != http.StatusConflict {
				t.Fatalf("enable answered %d: %s, want 409", status, body)
			}
			if !strings.Contains(body, tc.routeName(service)) || !strings.Contains(body, "publishing") {
				t.Errorf("answer %s does not name the route and publishing", body)
			}
			afterRoute, afterApp, afterAssigned := rowsOf(t, p, route)
			if afterRoute != beforeRoute || afterApp != beforeApp || afterAssigned != beforeAssigned {
				t.Errorf("a refused enable changed something:\n %s\n %s %q\n %s\n %s %q",
					beforeRoute, beforeApp, beforeAssigned, afterRoute, afterApp, afterAssigned)
			}
			if stub.saw("PATCH /edge/management/v1/services") {
				t.Errorf("the controller was changed: %v", stub.received())
			}
		})
	}
}

func TestEnablingBrowZerStillReplacesAPlainRoute(t *testing.T) {
	p := newProxyFlow(t)
	service := "svc-plain-" + p.f.suffix
	stub := integrityBrowZer(t, p, service)
	for _, body := range []map[string]any{{"path": "/one"}, {"domain": "plain-" + p.f.suffix + ".example.test"}} {
		for i := 0; i < 2; i++ {
			status, out := enableBrowZer(t, p, service, body)
			if status != http.StatusOK {
				t.Fatalf("enable %v (run %d): %d %s", body, i+1, status, out)
			}
		}
	}
	if !stub.saw("PATCH /edge/management/v1/services") {
		t.Errorf("the controller was not changed: %v", stub.received())
	}
	// The vhost write's own delete is keyed by its name; the path write's
	// covers every BrowZer route of the service and ran first.
	if n := scalarText(t, p, `SELECT COUNT(*)::text FROM proxy_routes WHERE ziti_service_name = $1`, service); n != "2" {
		t.Errorf("%s BrowZer routes for the service, want 2 (path and vhost, each replaced)", n)
	}
}

// ---- disabling BrowZer on a service, deleting a Ziti service ----

// browzerRemovals are the two other actions that delete a service's BrowZer
// routes.
func browzerRemovals(p *proxyFlow) []struct {
	name string
	run  func(t *testing.T, service string) (int, string)
} {
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: p.f.orgA})
	return []struct {
		name string
		run  func(t *testing.T, service string) (int, string)
	}{
		{"disable", func(t *testing.T, service string) (int, string) {
			w := call(t, p.svc, ctx, http.MethodPost, integrityZitiID+service, nil, p.svc.handleDisableBrowZerOnService)
			return w.Code, w.Body.String()
		}},
		{"delete", func(t *testing.T, service string) (int, string) {
			id := scalarText(t, p, `SELECT id::text FROM ziti_services WHERE name = $1`, service)
			w := call(t, p.svc, ctx, http.MethodDelete, id, nil, p.svc.handleDeleteZitiService)
			return w.Code, w.Body.String()
		}},
	}
}

func TestRemovingBrowZerRefusesToDeleteAPublishedApplicationsRoute(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	for _, tc := range browzerRemovals(p) {
		t.Run(tc.name, func(t *testing.T) {
			service := "svc-rm-" + tc.name + "-" + p.f.suffix
			_, route, app, _ := integrityPublish(t, p, "rm-"+tc.name, upstream.srv.URL)
			assignGroup(t, p, app)
			stub := integrityBrowZer(t, p, service)
			browzerise(t, p, route, "published "+service, service)
			beforeRoute, beforeApp, beforeAssigned := rowsOf(t, p, route)

			status, body := tc.run(t, service)
			if status != http.StatusConflict {
				t.Fatalf("answered %d: %s, want 409", status, body)
			}
			if !strings.Contains(body, "published "+service) || !strings.Contains(body, route) {
				t.Errorf("answer %s does not name the route", body)
			}
			afterRoute, afterApp, afterAssigned := rowsOf(t, p, route)
			if afterRoute != beforeRoute || afterApp != beforeApp || afterAssigned != beforeAssigned {
				t.Errorf("a refused request changed something:\n %s\n %s %q\n %s\n %s %q",
					beforeRoute, beforeApp, beforeAssigned, afterRoute, afterApp, afterAssigned)
			}
			for _, c := range stub.received() {
				if strings.HasPrefix(c, "PATCH ") || strings.HasPrefix(c, "DELETE ") {
					t.Errorf("the controller was changed: %s", c)
				}
			}
			if n := scalarText(t, p, `SELECT COUNT(*)::text FROM ziti_services WHERE name = $1`, service); n != "1" {
				t.Errorf("%s service records, want 1", n)
			}
		})
	}
}

func TestRemovingBrowZerStillDeletesAPlainRoute(t *testing.T) {
	p := newProxyFlow(t)
	for _, tc := range browzerRemovals(p) {
		t.Run(tc.name, func(t *testing.T) {
			service := "svc-rmplain-" + tc.name + "-" + p.f.suffix
			stub := integrityBrowZer(t, p, service)
			stub.on("DELETE /edge/management/v1/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
			if status, out := enableBrowZer(t, p, service, map[string]any{"path": "/" + tc.name}); status != http.StatusOK {
				t.Fatalf("enable: %d %s", status, out)
			}
			if status, body := tc.run(t, service); status != http.StatusOK {
				t.Fatalf("answered %d: %s, want 200", status, body)
			}
			if n := scalarText(t, p, `SELECT COUNT(*)::text FROM proxy_routes WHERE ziti_service_name = $1`, service); n != "0" {
				t.Errorf("%s BrowZer routes left, want 0", n)
			}
		})
	}
}

// ---- editing a route ----

func TestEditingARouteDoesNotEnableADisabledApplication(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	_, route, app, host := integrityPublish(t, p, "disabled", upstream.srv.URL)
	editRoute(t, p, route, `{"description":"enabled app"}`)
	if got := opens(t, p, p.f.userA, "user-a@example.test", host); got != http.StatusOK {
		t.Fatalf("the assigned person of an enabled application: %d, want 200", got)
	}
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE applications SET enabled = false WHERE id = $1::uuid`, app); err != nil {
		t.Fatal(err)
	}
	editRoute(t, p, route, `{"description":"edited"}`)
	if got := scalarText(t, p, `SELECT concat_ws(' ', enabled::text, description) FROM applications WHERE id = $1::uuid`, app); got != "false edited" {
		t.Errorf("application after the edit: %q, want it disabled and renamed", got)
	}
	if got := opens(t, p, p.f.userA, "user-a@example.test", host); got != http.StatusForbidden {
		t.Errorf("the assigned person of a disabled application: %d, want 403", got)
	}
}

func TestEditingAPublishedRouteWhoseApplicationWasDeletedLinksANewOne(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	_, route, app, host := integrityPublish(t, p, "gone", upstream.srv.URL)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM applications WHERE id = $1::uuid`, app); err != nil {
		t.Fatal(err)
	}
	editRoute(t, p, route, `{"description":"edited"}`)
	linked := scalarText(t, p, `SELECT COALESCE((SELECT id::text FROM applications WHERE route_id = $1::uuid AND org_id = $2::uuid), '')`, route, p.f.orgA)
	if linked == "" {
		t.Fatal("the new tile is not linked to the route")
	}
	if _, _, assigned := rowsOf(t, p, route); assigned != "" {
		t.Errorf("the new application has assignments: %q", assigned)
	}
	if got := opens(t, p, p.f.userA, "user-a@example.test", host); got != http.StatusForbidden {
		t.Errorf("an unassigned person: %d, want 403", got)
	}
	assignUser(t, p, p.f.userA, linked)
	if got := opens(t, p, p.f.userA, "user-a@example.test", host); got != http.StatusOK {
		t.Errorf("an assigned person: %d, want 200", got)
	}
}

// A tile that lost its link gets it back; one of another organization does not.
func TestEditingAPublishedRouteRelinksOnlyItsOwnOrganizationsTile(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	_, route, app, _ := integrityPublish(t, p, "relink", upstream.srv.URL)
	set := func(q string, args ...any) {
		t.Helper()
		if _, err := p.f.db.Pool.Exec(p.f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	link := func() string {
		return scalarText(t, p, `SELECT COALESCE(route_id::text, '') FROM applications WHERE id = $1::uuid`, app)
	}
	set(`UPDATE applications SET route_id = NULL WHERE id = $1::uuid`, app)
	editRoute(t, p, route, `{"description":"edited"}`)
	if link() != route {
		t.Errorf("route_id %q, want the route", link())
	}
	other := scalarText(t, p, `SELECT id::text FROM organizations WHERE id <> $1::uuid LIMIT 1`, p.f.orgA)
	set(`UPDATE applications SET route_id = NULL, org_id = $2::uuid WHERE id = $1::uuid`, app, other)
	editRoute(t, p, route, `{"description":"edited again"}`)
	if link() != "" {
		t.Errorf("another organization's tile was linked to the route")
	}
}

func TestEditingAHandMadeRouteNeverLinksItsTile(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("handmade")
	resp, out := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/routes", p.asAdmin(t, p.f.adminA, p.f.orgA, ""),
		`{"name":"hand-`+p.f.suffix+`","from_url":"https://`+host+`","to_url":"`+upstream.srv.URL+`"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route: %d %s", resp.StatusCode, out)
	}
	route := routeOn(t, p, host)
	tile := func() string {
		return scalarText(t, p, `SELECT COALESCE((SELECT COALESCE(route_id::text, 'unlinked') FROM applications WHERE client_id = $1), 'none')`, appTileClientID(route))
	}
	if tile() != "unlinked" {
		t.Errorf("tile after create: %s, want unlinked", tile())
	}
	editRoute(t, p, route, `{"description":"edited"}`)
	if tile() != "unlinked" {
		t.Errorf("tile after an edit: %s, want unlinked", tile())
	}
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM applications WHERE client_id = $1`, appTileClientID(route)); err != nil {
		t.Fatal(err)
	}
	editRoute(t, p, route, `{"description":"edited again"}`)
	if tile() != "unlinked" {
		t.Errorf("new tile: %s, want unlinked", tile())
	}
}

// ---- deleting a published application ----

func TestDeletingAPublishedApplicationUnpublishesIt(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	appID, route, app, host := integrityPublish(t, p, "unpub", upstream.srv.URL)
	handHost := p.routeHost("unpub-hand")
	if resp, out := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/routes", p.asAdmin(t, p.f.adminA, p.f.orgA, ""),
		`{"name":"hand-`+p.f.suffix+`","from_url":"https://`+handHost+`","to_url":"`+upstream.srv.URL+`"}`); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create route: %d %s", resp.StatusCode, out)
	}
	handRoute := routeOn(t, p, handHost)
	assignGroup(t, p, app)
	// Another published application keeps what it is assigned.
	_, otherRoute, _, _ := integrityPublish(t, p, "unpub-other", upstream.srv.URL)
	_, _, otherAssigned := rowsOf(t, p, otherRoute)
	handBefore := scalarText(t, p, `SELECT to_jsonb(r)::text FROM proxy_routes r WHERE id = $1::uuid`, handRoute)

	// The overlay the publish made.
	service := "openidx-unpub-" + p.f.suffix
	stub := integrityBrowZer(t, p, service)
	stub.on("DELETE /edge/management/v1/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE ziti_services SET route_id = $1::uuid WHERE name = $2`, route, service); err != nil {
		t.Fatal(err)
	}

	setEnforcement(p, true)
	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusOK {
		t.Fatalf("before the delete the assigned person gets %d %s", r.status, r.body)
	}

	resp, out := p.send(t, http.MethodDelete, proxyFlowDomain, "/api/v1/access/apps/"+appID, p.asAdmin(t, p.f.adminA, p.f.orgA, ""), "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d %s", resp.StatusCode, out)
	}
	removed, _ := decodeJSON(t, out)["removed_routes"].([]any)
	if len(removed) != 1 || removed[0].(map[string]any)["id"] != route {
		t.Errorf("answer %s does not list the removed route %s", out, route)
	}
	left := scalarText(t, p, `SELECT concat_ws(' ',
		(SELECT COUNT(*) FROM proxy_routes WHERE id = $1::uuid),
		(SELECT COUNT(*) FROM applications WHERE id = $2::uuid OR client_id = $3),
		(SELECT COUNT(*) FROM published_apps WHERE id = $4::uuid),
		(SELECT COUNT(*) FROM ziti_services WHERE name = $5))`, route, app, appTileClientID(route), appID, service)
	if left != "0 0 0 0" {
		t.Errorf("routes, applications, published apps, ziti services left: %s", left)
	}
	if n := scalarText(t, p, `SELECT concat_ws(' ',
		(SELECT COUNT(*) FROM user_application_assignments WHERE application_id = $1::uuid),
		(SELECT COUNT(*) FROM group_application_assignments WHERE application_id = $1::uuid))`, app); n != "0 0" {
		t.Errorf("user and group assignments left: %s", n)
	}
	if _, _, got := rowsOf(t, p, otherRoute); got != otherAssigned || got == "" {
		t.Errorf("another application's assignments: %q, want %q", got, otherAssigned)
	}
	if !stub.saw("DELETE /edge/management/v1/services/" + integrityZitiID + service) {
		t.Errorf("the overlay service was not removed: %v", stub.received())
	}
	if r := p.get(t, host, "/", cookie, nil); r.status == http.StatusOK {
		t.Errorf("after the delete the application still opens: %d %s", r.status, r.body)
	}
	if got := scalarText(t, p, `SELECT to_jsonb(r)::text FROM proxy_routes r WHERE id = $1::uuid`, handRoute); got != handBefore {
		t.Errorf("an unrelated route changed:\n %s\n %s", handBefore, got)
	}
	// The host is free again.
	next := seedPublishedApp(t, p, p.f.orgA, "next-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish-app", next, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Errorf("another application on the freed host: %d %s", status, body)
	}
}

// Another organization cannot unpublish the application.
func TestDeletingAnotherOrganizationsPublishedApplicationChangesNothing(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	appID, route, _, _ := integrityPublish(t, p, "foreign", upstream.srv.URL)
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: scalarText(t, p, `SELECT id::text FROM organizations WHERE id <> $1::uuid LIMIT 1`, p.f.orgA)})
	w := call(t, p.svc, ctx, http.MethodDelete, appID, nil, func(c *gin.Context) {
		c.Params = append(c.Params, gin.Param{Key: "appId", Value: appID})
		p.svc.handleDeleteApp(c)
	})
	if w.Code != http.StatusNotFound {
		t.Errorf("delete from another organization: %d %s", w.Code, w.Body.String())
	}
	before, app, _ := rowsOf(t, p, route)
	if before == "" || app == "" {
		t.Error("the route or its application is gone")
	}
}
