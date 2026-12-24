package access

import (
	"net/http"
	"testing"

	"go.uber.org/zap"
)

// A PUBLISH THAT COULD NOT PUT THE ROUTE ON THE OVERLAY SAYS SO.
//
// The publish paths only logged a failed Ziti enable and dropped the error of a
// failed BrowZer enable, so they answered success. Consolidation also turned
// BrowZer back on while the install had it off.

// overlayFixture is a proxy flow whose feature manager records features and
// leaves the controller to the reconciler.
func overlayFixture(t *testing.T) *proxyFlow {
	t.Helper()
	p := newProxyFlow(t)
	fm := NewFeatureManager(p.f.db, zap.NewNop())
	fm.SetReconcilerEnabled(true)
	p.svc.featureManager = fm
	return p
}

// refusingFeatures makes every feature record fail to be written; the returned
// func lifts that.
func refusingFeatures(t *testing.T, p *proxyFlow) func() {
	t.Helper()
	refuseWrites(t, p.f.db, p.f.ctx, "service_features", "INSERT")
	return func() {
		if _, err := p.f.db.Pool.Exec(p.f.ctx, `DROP TRIGGER refuse_service_features_insert_trg ON service_features`); err != nil {
			t.Fatal(err)
		}
	}
}

func (p *proxyFlow) publishZiti(t *testing.T, appID string) (int, string) {
	t.Helper()
	resp, out := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/apps/"+appID+"/publish",
		p.asAdmin(t, p.f.adminA, p.f.orgA, ""), `{"path_ids":[],"enable_ziti":true}`)
	return resp.StatusCode, out
}

func TestAPublishWhoseOverlayStepFailsAnswersAnErrorAndLeavesNothingHalfMade(t *testing.T) {
	p := overlayFixture(t)
	upstream := newRecordingUpstream(t)

	// A first publish: nothing is left.
	host := p.routeHost("overlay-first")
	appID := seedPublishedApp(t, p, p.f.orgA, "overlay-first-"+p.f.suffix, upstream.srv.URL, host, "/")
	lift := refusingFeatures(t, p)
	status, body := p.publishZiti(t, appID)
	if status != http.StatusBadGateway {
		t.Fatalf("publish whose Ziti step fails: %d %s, want 502", status, body)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE from_url = $1`, "https://"+host); n != 0 {
		t.Errorf("the failed publish left %d routes", n)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM applications WHERE name = $1`, "overlay-first-"+p.f.suffix); n != 0 {
		t.Errorf("the failed publish left %d applications", n)
	}
	if got := scalarText(t, p, `SELECT status FROM published_apps WHERE id = $1::uuid`, appID); got == "published" {
		t.Errorf("the failed publish recorded the app as published")
	}
	lift()
	if status, body := p.publishZiti(t, appID); status != http.StatusOK {
		t.Fatalf("the same publish without the fault: %d %s", status, body)
	}
	if got := scalarText(t, p, `SELECT ziti_enabled::text FROM proxy_routes WHERE id = $1::uuid`, routeOn(t, p, host)); got != "true" {
		t.Errorf("ziti_enabled=%s after a publish that asked for it", got)
	}

	// A route that already exists stays, with its assignments.
	host = p.routeHost("overlay-again")
	appID = seedPublishedApp(t, p, p.f.orgA, "overlay-again-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("publish: %d %s", status, body)
	}
	route := routeOn(t, p, host)
	assignUser(t, p, p.f.userA, scalarText(t, p, `SELECT id::text FROM applications WHERE route_id = $1::uuid`, route))
	lift = refusingFeatures(t, p)
	if status, body := p.publishZiti(t, appID); status != http.StatusBadGateway {
		t.Fatalf("publishing again with a failing Ziti step: %d %s, want 502", status, body)
	}
	lift()
	if _, _, assigned := rowsOf(t, p, route); routeOn(t, p, host) != route || assigned != "u:"+p.f.userA {
		t.Errorf("the failed publish changed the route or its assignments (%q)", assigned)
	}
}

func TestAPublishThatAsksForAnOverlayTheInstallDoesNotHaveIsRefused(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.featureManager = nil
	upstream := newRecordingUpstream(t)
	host := p.routeHost("no-overlay")
	appID := seedPublishedApp(t, p, p.f.orgA, "no-overlay-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishZiti(t, appID); status != http.StatusServiceUnavailable {
		t.Fatalf("publish asking for Ziti: %d %s, want 503", status, body)
	}
	if routeOn(t, p, host) != "" {
		t.Errorf("the refused publish made a route")
	}
}

// overlayRoutes seeds a legacy application: a serving path route with Ziti and
// BrowZer on it, under the old per-path service name, and a second path route.
func overlayRoutes(t *testing.T, p *proxyFlow, name, host, target string) (appID, first, second string) {
	t.Helper()
	appID = seedPublishedApp(t, p, p.f.orgA, name, target, host, "/")
	first, _ = seedPathRoute(t, p, appID, name+"/one", host, "/one", target, true)
	second, _ = seedPathRoute(t, p, appID, name+"/two", host, "/two", target, false)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `
		UPDATE proxy_routes SET ziti_enabled = true, browzer_enabled = true, ziti_service_name = 'openidx-legacy-one'
		 WHERE id = $1::uuid`, first); err != nil {
		t.Fatal(err)
	}
	return
}

func TestConsolidationDoesNotTurnBrowZerOnWhileItIsOff(t *testing.T) {
	p := overlayFixture(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("frozen")
	appID, first, second := overlayRoutes(t, p, "frozen-"+p.f.suffix, host, upstream.srv.URL)

	p.svc.config.BrowZerEnabled = false
	before, _, _ := rowsOf(t, p, first)
	status, body := p.publishAs(t, "consolidate", appID, p.f.adminA, p.f.orgA, "", host, "/")
	if status != http.StatusBadRequest {
		t.Fatalf("consolidate a BrowZer app with BrowZer off: %d %s, want 400", status, body)
	}
	if after, _, _ := rowsOf(t, p, first); after != before {
		t.Errorf("the refused consolidation changed the BrowZer route")
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE id = $1::uuid`, second); n != 1 {
		t.Errorf("the refused consolidation deleted a route")
	}

	p.svc.config.BrowZerEnabled = true
	if status, body := p.publishAs(t, "consolidate", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("consolidate with BrowZer on: %d %s", status, body)
	}
	want := "true true openidx-frozen-" + p.f.suffix
	if got := scalarText(t, p, `SELECT concat_ws(' ', ziti_enabled::text, browzer_enabled::text, ziti_service_name) FROM proxy_routes WHERE id = $1::uuid`, first); got != want {
		t.Errorf("the consolidated route: %q, want %q", got, want)
	}
}

func TestAConsolidationWhoseOverlayStepFailsRemovesNoRoute(t *testing.T) {
	p := overlayFixture(t)
	p.svc.config.BrowZerEnabled = true
	upstream := newRecordingUpstream(t)
	host := p.routeHost("overlay-consolidate")
	appID, first, second := overlayRoutes(t, p, "overlay-consolidate-"+p.f.suffix, host, upstream.srv.URL)

	lift := refusingFeatures(t, p)
	status, body := p.publishAs(t, "consolidate", appID, p.f.adminA, p.f.orgA, "", host, "/")
	if status != http.StatusBadGateway {
		t.Fatalf("consolidate whose Ziti step fails: %d %s, want 502", status, body)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE id IN ($1::uuid, $2::uuid)`, first, second); n != 2 {
		t.Errorf("%d of the two routes are left, want both", n)
	}
	if got := scalarText(t, p, `SELECT concat_ws(' ', ziti_enabled::text, browzer_enabled::text) FROM proxy_routes WHERE id = $1::uuid`, first); got != "true true" {
		t.Errorf("the kept route lost its overlay flags (%s), so consolidating again would not restore them", got)
	}

	lift()
	if status, body := p.publishAs(t, "consolidate", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("consolidate again: %d %s", status, body)
	}
	if got := scalarText(t, p, `SELECT concat_ws(' ', ziti_enabled::text, browzer_enabled::text) FROM proxy_routes WHERE id = $1::uuid`, first); got != "true true" {
		t.Errorf("after the retry: %s", got)
	}
	if n := countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE id = $1::uuid`, second); n != 0 {
		t.Errorf("after the retry the superseded route is still there")
	}
}

// The overlay is told the host and port of the target; a target that names no
// host is refused rather than hosted as localhost:80.
func TestAPublishHandsTheOverlayTheTargetOrRefusesIt(t *testing.T) {
	p := overlayFixture(t)
	for _, tc := range []struct{ name, target, want string }{
		{"no-scheme", "app.internal.example:8080", "app.internal.example 8080"},
		{"no-host", ":8080", ""},
		{"unparsable", "10.0.0.5:8080", "10.0.0.5 8080"},
	} {
		host := p.routeHost("target-" + tc.name)
		appID := seedPublishedApp(t, p, p.f.orgA, "target-"+tc.name+"-"+p.f.suffix, tc.target, host, "/")
		status, body := p.publishZiti(t, appID)
		if tc.want == "" {
			if status != http.StatusBadRequest || routeOn(t, p, host) != "" {
				t.Errorf("%s: %d %s, want 400 and no route", tc.name, status, body)
			}
			continue
		}
		if status != http.StatusOK {
			t.Errorf("%s: %d %s", tc.name, status, body)
			continue
		}
		if got := scalarText(t, p, `SELECT concat_ws(' ', config->>'ziti_host', config->>'ziti_port') FROM service_features
			WHERE route_id = $1::uuid AND feature_name = 'ziti'`, routeOn(t, p, host)); got != tc.want {
			t.Errorf("%s: the overlay is told %q, want %q", tc.name, got, tc.want)
		}
	}
}
