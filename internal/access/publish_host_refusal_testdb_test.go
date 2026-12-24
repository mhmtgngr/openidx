package access

import (
	"net/http"
	"strings"
	"testing"
)

// The three publish paths refuse a new public host that can never be an
// application host, as the route API refuses it in from_url: nothing is
// published. A host the application already holds keeps publishing.
func TestThePublishPathsRefuseAHostThatIsNeverAnApplicationHost(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)

	seed := func(t *testing.T, name, stored string) string {
		t.Helper()
		return seedPublishedApp(t, p, p.f.orgA, name+"-"+p.f.suffix, upstream.srv.URL, stored, "/")
	}
	publish := func(t *testing.T, kind, appID, host string) (int, string) {
		t.Helper()
		if kind == "publish" && host != "" {
			resp, out := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/apps/"+appID+"/publish",
				p.asAdmin(t, p.f.adminA, p.f.orgA, ""), `{"path_ids":[],"from_url_prefix":"`+host+`"}`)
			return resp.StatusCode, out
		}
		return p.publishAs(t, kind, appID, p.f.adminA, p.f.orgA, "", host, "/")
	}
	routes := func(t *testing.T, appID string) int {
		t.Helper()
		return countOf(t, p, `SELECT COUNT(*) FROM proxy_routes WHERE published_app_id = $1::uuid`, appID)
	}
	refused := func(t *testing.T, status int, body, appID string) {
		t.Helper()
		if status != http.StatusBadRequest || !strings.Contains(body, `"from_url_refused"`) || !strings.Contains(body, "never served as an application") {
			t.Errorf("publish: %d %s, want 400 from_url_refused", status, body)
		}
		if n := routes(t, appID); n != 0 {
			t.Errorf("a refused publish made %d route(s)", n)
		}
	}
	allowed := func(t *testing.T, status int, body, appID string) {
		t.Helper()
		if status != http.StatusOK || routes(t, appID) != 1 {
			t.Errorf("publish: %d %s, want 200 and one route", status, body)
		}
	}

	for _, kind := range []string{"publish-app", "publish"} {
		t.Run(kind, func(t *testing.T) {
			for label, host := range map[string]string{
				"a single label":     "wiki-" + kind + "-" + p.f.suffix,
				"a cluster name":     kind + "-" + p.f.suffix + ".prod.svc",
				"OpenIDX's own host": proxyFlowDomain,
			} {
				app := seed(t, kind+"-"+strings.ReplaceAll(label, " ", "-"), "")
				t.Run(label, func(t *testing.T) {
					status, body := publish(t, kind, app, host)
					refused(t, status, body, app)
				})
			}
			t.Run("a dotted name", func(t *testing.T) {
				app := seed(t, kind+"-dotted", "")
				status, body := publish(t, kind, app, p.routeHost(kind+"-dotted"))
				allowed(t, status, body, app)
			})
			t.Run("the host the application already holds", func(t *testing.T) {
				host := "held-" + kind + "-" + p.f.suffix
				app := seed(t, kind+"-held", host)
				status, body := publish(t, kind, app, host)
				allowed(t, status, body, app)
			})
		})
	}

	// consolidate takes no host: it publishes the stored one, or builds one
	// from the apps domain.
	t.Run("consolidate", func(t *testing.T) {
		was := p.svc.config.AccessAppsDomain
		t.Cleanup(func() { p.svc.config.AccessAppsDomain = was })
		t.Run("a built host that is a cluster name", func(t *testing.T) {
			p.svc.config.AccessAppsDomain = "prod.cluster.local"
			app := seed(t, "consolidate-built-refused", "")
			status, body := publish(t, "consolidate", app, "")
			refused(t, status, body, app)
		})
		t.Run("a built dotted host", func(t *testing.T) {
			p.svc.config.AccessAppsDomain = "apps.example.test"
			app := seed(t, "consolidate-built", "")
			status, body := publish(t, "consolidate", app, "")
			allowed(t, status, body, app)
		})
		t.Run("the host the application already holds", func(t *testing.T) {
			app := seed(t, "consolidate-held", "held-consolidate-"+p.f.suffix)
			status, body := publish(t, "consolidate", app, "")
			allowed(t, status, body, app)
		})
	})
}
