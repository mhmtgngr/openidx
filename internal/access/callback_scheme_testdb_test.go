package access

import (
	"net/http"
	"net/url"
	"testing"
)

// A default install has an edge that ends TLS and is not a trusted hop. A
// sign-in started on a published application's host behind it sends
// /oauth/authorize a return address the access-proxy client holds, whether the
// edge declares https or says nothing.
func TestSignInBehindAnUntrustedEdgeReturnsToARegisteredAddress(t *testing.T) {
	p := newProxyFlow(t)
	// No hop this test connects from is trusted.
	configureTrustedEdge(t, "192.0.2.1/32")
	upstream := newRecordingUpstream(t)
	host := p.routeHost("untrusted-edge")
	appID := seedPublishedApp(t, p, p.f.orgA, "untrusted-edge-"+p.f.suffix, upstream.srv.URL, host, "/")
	if status, body := p.publishAs(t, "publish-app", appID, p.f.adminA, p.f.orgA, "", host, "/"); status != http.StatusOK {
		t.Fatalf("publish: %d %s", status, body)
	}
	for _, tc := range []struct{ name, proto string }{
		{"the edge declares https", "https"},
		{"the edge declares nothing", ""},
		{"a client sends http", "http"},
	} {
		h := http.Header{"Accept": {"text/html"}}
		if tc.proto != "" {
			h.Set("X-Forwarded-Proto", tc.proto)
		}
		login := p.get(t, host, "/access/.auth/login", "", h)
		to, err := url.Parse(login.location)
		if err != nil || login.status != http.StatusFound {
			t.Fatalf("%s: login: %d %q %s", tc.name, login.status, login.location, login.body)
		}
		uri := to.Query().Get("redirect_uri")
		if want := "https://" + host + "/access/.auth/callback"; uri != want {
			t.Errorf("%s: redirect_uri %q, want %q", tc.name, uri, want)
		}
		if countOf(t, p, `SELECT COUNT(*) FROM oauth_clients WHERE client_id = 'access-proxy' AND redirect_uris @> to_jsonb($1::text)`, uri) == 0 {
			t.Errorf("%s: the access-proxy client does not hold %q", tc.name, uri)
		}
	}
}
