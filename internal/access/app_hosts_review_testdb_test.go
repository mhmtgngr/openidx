package access

import (
	"net/http"
	"strings"
	"testing"

	"go.uber.org/zap"
)

// The proxy reads the tenant's policies under row-level security, so the
// request has to carry the route's organization on every path. The tenant
// resolver attaches none on /health, /metrics, /ready, /live and the login
// branding path, which are the application's own on an application host: an
// attribute deny policy found no rows there and admitted.
func TestAnApplicationHostJudgesEveryPathInTheRoutesOrganization(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, routeID := p.appHostRoute(t, "org-paths", up.srv.URL, true)
	single := "intranet" + p.f.suffix
	var singleID string
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, $3, $4, true) RETURNING id::text`,
		p.f.orgA, "single-"+p.f.suffix, "https://"+single, up.srv.URL).Scan(&singleID); err != nil {
		t.Fatalf("seed route: %v", err)
	}
	for _, id := range []string{routeID, singleID} {
		var app string
		if err := p.f.db.Pool.QueryRow(p.f.ctx, `INSERT INTO applications (client_id, name, type, protocol, enabled, route_id, org_id)
			VALUES ($1, $1, 'proxy', 'proxy', true, $2::uuid, $3::uuid) RETURNING id::text`,
			"proxy-app-"+id, id, p.f.orgA).Scan(&app); err != nil {
			t.Fatalf("seed application: %v", err)
		}
		p.exec(t, `INSERT INTO abac_policies (org_id, name, resource_type, resource_id, conditions, effect, priority, enabled)
			VALUES ($1::uuid, $2, 'application', $3::uuid,
			        '[{"attribute":"department","operator":"eq","value":"Contractors"}]'::jsonb, 'deny', 10, true)`,
			p.f.orgA, "deny-"+id, app)
	}
	p.exec(t, `UPDATE users SET department = 'Contractors' WHERE id = $1::uuid`, p.f.userA)
	p.svc.config.ABACEnforce = "enforce"

	p.issuer.as(p.f.userA, "user-a@example.test")
	denied, _ := p.signIn(t, host, "")
	deniedSingle, _ := p.signIn(t, single, "")
	p.issuer.as(p.f.operatorA, "operator-a@example.test")
	allowed, _ := p.signIn(t, host, "")

	// From here the proxy reads as the runtime role does.
	p.svc.db = p.f.connectAsAppRole(t)

	paths := []string{"/", "/health", "/health/x", "/metrics", "/ready", "/live", "/live/x", "/api/v1/identity/branding"}
	for _, path := range paths {
		for _, slug := range []string{"", "tenant-" + p.f.suffix, "no-such-organization"} {
			header := map[string]string{"Cookie": denied.Name + "=" + denied.Value}
			if slug != "" {
				header["X-Org-Slug"] = slug
			}
			before := up.count()
			resp, body := p.appRequest(t, http.MethodGet, host, path, header)
			if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "denied by policy") || up.count() != before {
				t.Errorf("a denied user, %s with X-Org-Slug %q: %d %q, want 403 by policy and nothing forwarded",
					path, slug, resp.StatusCode, body)
			}
		}
		before := up.count()
		resp, body := p.appRequest(t, http.MethodGet, host, path, map[string]string{"Cookie": allowed.Name + "=" + allowed.Value})
		if resp.StatusCode != http.StatusOK || up.count() != before+1 {
			t.Errorf("a user no policy names, %s: %d %q, want the application", path, resp.StatusCode, body)
		}
	}
	// A single-label host is proxied by the service's own router, which holds
	// the same controls.
	before := up.count()
	resp, body := p.appRequest(t, http.MethodGet, single, "/health/x",
		map[string]string{"Cookie": deniedSingle.Name + "=" + deniedSingle.Value})
	if resp.StatusCode != http.StatusForbidden || up.count() != before {
		t.Errorf("a denied user on a single-label host: %d %q, want 403", resp.StatusCode, body)
	}
}

// The names the other services and probes call the access service by are not
// application hosts, so a route on one takes none of the service's paths.
func TestARouteOnAServiceNameDoesNotTakeTheServicesPaths(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	names := []string{
		"access-service", "localhost", "127.0.0.1", "openidx-access-service",
		"openidx-access-service.openidx", "openidx-access-service.openidx.svc",
		"openidx-access-service.openidx.svc.cluster.local", "access-service.localhost",
	}
	for i, name := range names {
		var id string
		if err := p.f.db.Pool.QueryRow(p.f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
			VALUES ($1::uuid, $2, $3, $4, false) RETURNING id::text`,
			p.f.orgB, "svc-"+string(rune('a'+i))+p.f.suffix, "http://"+name+":8007", up.srv.URL).Scan(&id); err != nil {
			t.Fatalf("seed route on %s: %v", name, err)
		}
		t.Cleanup(func() {
			_, _ = p.f.db.Pool.Exec(p.f.ctx, `DELETE FROM proxy_routes WHERE id = $1::uuid`, id)
		})
	}
	for _, name := range names {
		asked := name + ":8007"
		before := up.count()
		resp, body := p.appRequest(t, http.MethodGet, asked, "/api/v1/access/pam/broker/ziti-bindings",
			map[string]string{"X-Internal-Token": "secret", "Authorization": "Bearer x"})
		if resp.StatusCode != http.StatusUnauthorized || up.count() != before {
			t.Errorf("the route API on %s: %d %q, want the service's refusal and nothing forwarded", asked, resp.StatusCode, body)
		}
		if _, body = p.appRequest(t, http.MethodGet, asked, "/health", nil); body != "access-service" {
			t.Errorf("/health on %s: %q, want the service", asked, body)
		}
	}
}

// Publishing an application routes its host at the APISIX edge at once, not at
// the next restart.
func TestPublishingAnApplicationRoutesItsHostAtTheEdge(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	client := &recordingAPISIX{put: map[string]map[string]interface{}{}}
	tm := NewBrowZerTargetManager(p.f.db, zap.NewNop(), t.TempDir()+"/targets.json")
	tm.SetAPISIXReconciler(NewAPISIXReconciler(p.f.db, zap.NewNop(), client, tm,
		APISIXRouteOpts("", 0, nil, "http://access-service:8007/api/v1/access/auth/decide").ServingApplicationHosts(p.svc.config)))
	p.svc.browzerTargetManager = tm

	for _, kind := range []string{"publish-app", "publish", "consolidate"} {
		t.Run(kind, func(t *testing.T) {
			host := p.routeHost("edge-" + kind)
			appID := seedPublishedApp(t, p, p.f.orgA, "edge-"+kind+"-"+p.f.suffix, up.srv.URL, host, "/")
			if status, body := p.publishAs(t, kind, appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
				t.Fatalf("publish: %d %s", status, body)
			}
			name := "oidx-route-" + routeOn(t, p, host)
			if client.put[name] == nil {
				t.Errorf("%s did not route %s at the edge", kind, host)
			}

			// A refused publish writes nothing to the edge.
			client.put = map[string]map[string]interface{}{}
			other := seedPublishedApp(t, p, p.f.orgB, "edge-other-"+kind+"-"+p.f.suffix, up.srv.URL, host, "/")
			if status, body := p.publishAs(t, kind, other, p.f.adminB, p.f.orgB, "tenant-"+p.f.suffix, host, "/"); status != http.StatusConflict {
				t.Fatalf("publish by another organization: %d %s, want 409", status, body)
			}
			if len(client.put) != 0 {
				t.Errorf("a refused publish wrote %v to the edge", client.put)
			}
		})
	}
}
