package access

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
)

// The timeout columns have a default and allow NULL. A row holding NULL is
// still the host's route, and reads as the default.
func TestARouteWithNoTimeoutValueIsStillServed(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host, route := handMadeRoute(t, p, upstream.srv.URL, "nulltimeouts", "")
	p.f.liveExec(t, `UPDATE proxy_routes SET idle_timeout = NULL, absolute_timeout = NULL WHERE id = $1::uuid`, route)

	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Fatalf("a signed-in request: %d %s (upstream %d), want 200", r.status, r.body, upstream.count())
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusOK {
		t.Errorf("forward-auth: %d %s, want 200", code, body)
	}
	// Refused without a session, as before.
	if r := p.get(t, host, "/", "", nil); r.status != http.StatusFound {
		t.Errorf("no session: %d %s, want the redirect to sign in", r.status, r.body)
	}

	admin := p.asAdmin(t, p.f.adminA, p.f.orgA, "")
	resp, body := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/routes/"+route, admin, "")
	var one ProxyRoute
	if err := json.Unmarshal([]byte(body), &one); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("get route: %d %s %v", resp.StatusCode, body, err)
	}
	if one.IdleTimeout != 900 || one.AbsoluteTimeout != 43200 {
		t.Errorf("timeouts = %d/%d, want the defaults 900/43200", one.IdleTimeout, one.AbsoluteTimeout)
	}
	resp, body = p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/routes?limit=100", admin, "")
	var list struct {
		Routes []ProxyRoute `json:"routes"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("list: %d %v %s", resp.StatusCode, err, body)
	}
	found := false
	for _, r := range list.Routes {
		found = found || r.ID == route
	}
	if !found {
		t.Errorf("the route is missing from the list")
	}
}

// Every other column a lookup reads allows NULL too. Such a row is served and
// asks for sign-in; a NULL enabled is not served, and is not shown as enabled.
func TestARouteWithEmptyColumnsIsServedAndAsksForSignIn(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host, route := handMadeRoute(t, p, upstream.srv.URL, "nullcolumns", "")
	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	p.f.liveExec(t, `UPDATE proxy_routes SET description = NULL, preserve_host = NULL, require_auth = NULL,
		allowed_roles = NULL, allowed_groups = NULL, policy_ids = NULL, idle_timeout = NULL, absolute_timeout = NULL,
		cors_allowed_origins = NULL, custom_headers = NULL, priority = NULL, created_at = NULL, updated_at = NULL,
		ziti_enabled = NULL, route_type = NULL, reverify_interval = NULL, require_device_trust = NULL,
		max_risk_score = NULL, browzer_enabled = NULL
		WHERE id = $1::uuid`, route)

	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Errorf("a signed-in request: %d %s (upstream %d), want 200", r.status, r.body, upstream.count())
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusOK {
		t.Errorf("forward-auth: %d %s, want 200", code, body)
	}
	if r := p.get(t, host, "/", "", nil); r.status != http.StatusFound || upstream.count() != 1 {
		t.Errorf("no session: %d %s, want the redirect to sign in", r.status, r.body)
	}

	// The recheck of an open connection reads the same: a connection admitted
	// with no sign-in is cut.
	orgCtx := context.Background()
	if reason, err := p.svc.judgeLive(orgCtx, &liveConn{routeID: route, host: host, orgID: p.f.orgA}); err != nil || reason != cutRouteClosed {
		t.Errorf("an anonymous connection on the route: %q %v, want %q", reason, err, cutRouteClosed)
	}

	admin := p.asAdmin(t, p.f.adminA, p.f.orgA, "")
	read := func(path string, into any) {
		t.Helper()
		resp, body := p.send(t, http.MethodGet, proxyFlowDomain, path, admin, "")
		if err := json.Unmarshal([]byte(body), into); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d %s %v", path, resp.StatusCode, body, err)
		}
	}
	listed := func(wantEnabled bool) {
		t.Helper()
		var one ProxyRoute
		read("/api/v1/access/routes/"+route, &one)
		if !one.RequireAuth || one.PreserveHost || one.Priority != 0 || one.Enabled != wantEnabled {
			t.Errorf("get: require_auth=%t preserve_host=%t priority=%d enabled=%t, want true false 0 %t",
				one.RequireAuth, one.PreserveHost, one.Priority, one.Enabled, wantEnabled)
		}
		var list struct {
			Routes []ProxyRoute `json:"routes"`
		}
		read("/api/v1/access/routes?limit=100", &list)
		var over struct {
			Routes []OverviewRoute `json:"routes"`
		}
		read("/api/v1/access/overview", &over)
		inList, inOverview := false, false
		for _, r := range list.Routes {
			if r.ID == route {
				inList = r.RequireAuth && r.Enabled == wantEnabled
			}
		}
		for _, r := range over.Routes {
			if r.ID == route {
				inOverview = r.RequireAuth && r.Enabled == wantEnabled
			}
		}
		if !inList || !inOverview {
			t.Errorf("list shows the route: %t, overview shows it: %t, want both with enabled=%t", inList, inOverview, wantEnabled)
		}
	}
	listed(true)

	p.f.liveExec(t, `UPDATE proxy_routes SET enabled = NULL WHERE id = $1::uuid`, route)
	if r := p.get(t, host, "/", cookie, nil); r.status == http.StatusOK || upstream.count() != 1 {
		t.Errorf("enabled NULL: %d %s (upstream %d), want the route not served", r.status, r.body, upstream.count())
	}
	listed(false)
}
