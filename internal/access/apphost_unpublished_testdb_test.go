package access

import (
	"net/http"
	"strings"
	"testing"
)

// A NAME UNDER THE APPS DOMAIN THAT NO APPLICATION HOLDS ANSWERS NOTHING.
//
// The edges send every name under the domain to the access service. It used to
// answer such a name with its own router: the management API, the health and
// metrics endpoints and sign-in.
func TestAnUnpublishedNameUnderTheAppsDomainAnswersNothing(t *testing.T) {
	p := newProxyFlow(t)
	domain := "apps-" + p.f.suffix + ".example.test"
	p.svc.config.AccessAppsDomain = domain
	up := newRecordingUpstream(t)
	published := "crm." + domain
	p.f.seedProxyRoute(t, p.f.orgA, published, up.srv.URL)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET require_auth = false
		WHERE org_id = $1::uuid AND from_url = $2`, p.f.orgA, "https://"+published); err != nil {
		t.Fatalf("open the route: %v", err)
	}

	paths := []string{"/", "/health", "/health/ready", "/access/ready", "/metrics",
		"/api/v1/access/routes", "/access/.auth/login"}
	unknown := "nothing." + domain
	for _, host := range []string{unknown, strings.ToUpper(unknown), unknown + ".", unknown + "..",
		unknown + ":8443", strings.ToUpper(unknown) + ".:443", "a.b." + domain,
		// Port parts that are no port. An edge takes the name up to the first colon.
		unknown + "::", unknown + ":1:2", unknown + ".::", unknown + ":.svc", unknown + ":.localhost",
		published + "::", published + ":1:2"} {
		for _, path := range paths {
			resp, body := p.appRequest(t, http.MethodGet, host, path, nil)
			if resp.StatusCode != http.StatusNotFound || body != `{"error":"no application is published on this host"}` ||
				resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Location") != "" {
				t.Errorf("%s on %s: %d %q %v, want the fixed 404", path, host, resp.StatusCode, body, resp.Header)
			}
		}
	}
	if up.count() != 0 {
		t.Errorf("an unpublished name reached the application")
	}

	// A published name under the domain is the application's on every path.
	for _, path := range []string{"/health", "/metrics", "/api/v1/access/x", "/healthcare"} {
		before := up.count()
		resp, body := p.appRequest(t, http.MethodGet, published, path, nil)
		if resp.StatusCode != http.StatusOK || body != "upstream-ok" || up.count() != before+1 || up.last(t).URL.Path != path {
			t.Errorf("%s on the published name: %d %q, want the application", path, resp.StatusCode, body)
		}
	}

	serviceAnswers := func(host, why string) {
		t.Helper()
		if _, body := p.appRequest(t, http.MethodGet, host, "/health", nil); body != "access-service" {
			t.Errorf("%s: /health on %s answered %q, want the access service", why, host, body)
		}
	}
	serviceAnswers(p.ownHost, "the service's own host")
	serviceAnswers(domain, "the bare domain")
	serviceAnswers("x"+domain, "a name that only ends in the domain's letters")
	// One of OpenIDX's own hosts may lie under the domain.
	p.svc.config.PublicBaseURL = "https://console." + domain
	serviceAnswers("console."+domain, "an own host under the domain")
	// The domain as an operator may write it.
	p.svc.config.AccessAppsDomain = "*." + strings.ToUpper(domain) + "."
	if resp, _ := p.appRequest(t, http.MethodGet, unknown, "/health", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("domain written as %q: %d, want 404", p.svc.config.AccessAppsDomain, resp.StatusCode)
	}
	p.svc.config.AccessAppsDomain = ""
	serviceAnswers(unknown, "no apps domain")
}
