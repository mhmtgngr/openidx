package access

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
)

// A CGI-style application reads X_Forwarded_User and X-Forwarded-User as one
// variable, so a client's copy of a header the proxy owns is removed in either
// spelling, on the route path and on the overlay path. The route's own
// custom_headers and every unrelated header still arrive.
func TestAClientsSpellingOfAProxyHeaderDoesNotReachTheApplication(t *testing.T) {
	owned := []string{
		"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Name", "X-Forwarded-Roles", "X-Forwarded-Groups",
		"X-Forwarded-Preferred-Username", "X-Forwarded-Access-Token", "X-Forwarded-Route", "X-Risk-Score",
		"X-Ziti-Identity", "X-Auth-Request-User", "X-Auth-Request-Anything", "X-Real-IP", "X-Forwarded-For",
		"X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "X-Forwarded-Port", "X-Forwarded-Prefix",
		"X-Forwarded-Ssl", "X-Forwarded-Scheme", "X-Original-URL", "X-Rewrite-URL", "X-Original-Host",
		"X-Org-Slug", "X-Org-ID",
	}
	const lie = "forged-by-client"
	request := func(frontendURL string) *http.Request {
		req, err := http.NewRequest("GET", frontendURL+"/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range owned {
			// Set directly: Header.Set would rewrite the underscore spellings.
			req.Header[h] = []string{lie}
			req.Header[strings.ReplaceAll(h, "-", "_")] = append(req.Header[strings.ReplaceAll(h, "-", "_")], lie)
		}
		req.Header["x_forwarded-user"] = []string{lie}
		req.Header["X_Custom_Thing"] = []string{"kept"}
		req.Header["X-Forwardedness"] = []string{"kept"}
		return req
	}
	route := &ProxyRoute{CustomHeaders: map[string]string{
		"X-Forwarded-Prefix": "/configured", "X_Original_URL": "configured", "X_Forwarded_User": lie,
		"X-Org-ID": "tenant-of-the-app",
	}}
	session := &ProxySession{UserID: "u-1", Email: "u@example.test", Name: "U", Roles: []string{"staff"}}

	check := func(t *testing.T, seen http.Header, allowed map[string]string) {
		t.Helper()
		for name, values := range seen {
			if strings.Contains(strings.Join(values, ","), lie) {
				t.Errorf("the client's %s reached the application: %q", name, values)
			}
		}
		for name, want := range allowed {
			if got := strings.Join(seen[http.CanonicalHeaderKey(name)], ","); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
	}

	t.Run("route path", func(t *testing.T) {
		seen := runThrough(t, func(target *url.URL) *httputil.ReverseProxy {
			return &httputil.ReverseProxy{Rewrite: proxyRewrite(target, route, session, "192.0.2.1", "https")}
		}, request)
		check(t, seen.header, map[string]string{
			"X-Forwarded-User": "u-1", "X-Forwarded-Email": "u@example.test", "X-Forwarded-Name": "U",
			"X-Forwarded-Roles": "staff", "X-Forwarded-For": "192.0.2.1", "X-Real-IP": "192.0.2.1",
			"X-Forwarded-Proto": "https", "X-Forwarded-Prefix": "/configured", "X_Original_URL": "configured",
			"X-Org-ID": "tenant-of-the-app", "X_Custom_Thing": "kept", "X-Forwardedness": "kept",
		})
	})
	t.Run("overlay path", func(t *testing.T) {
		seen := runThrough(t, func(target *url.URL) *httputil.ReverseProxy {
			return &httputil.ReverseProxy{Rewrite: zitiProxyRewrite(target, "u-1", "u@example.test", "U", "staff")}
		}, request)
		check(t, seen.header, map[string]string{
			"X-Forwarded-User": "u-1", "X-Ziti-Identity": "u-1", "X_Custom_Thing": "kept", "X-Forwardedness": "kept",
		})
	})
}

// The route API refuses a custom header that names the identity in either
// spelling, and accepts an unrelated one with an underscore.
func TestARouteCannotConfigureAnIdentityHeaderByAnotherSpelling(t *testing.T) {
	for _, name := range []string{"X_Forwarded_User", "x_auth_request_email", "X-Forwarded_Groups"} {
		if identityCustomHeader(map[string]string{name: "v"}) != name {
			t.Errorf("%s was accepted as a custom header", name)
		}
	}
	for _, name := range []string{"X_Custom_Thing", "X_Forwarded_Prefix"} {
		if got := identityCustomHeader(map[string]string{name: "v"}); got != "" {
			t.Errorf("%s was refused as a custom header", name)
		}
	}
}
