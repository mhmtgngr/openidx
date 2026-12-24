package access

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
)

// Toward the application the proxy is the only hop that speaks for the client.
// Remote-User, a forwarded client certificate and an X-Forwarded-* name the
// proxy never writes reached the application as the client typed them, and an
// application that trusts its proxy believes each of them.
func TestAClientCannotTellTheApplicationWhoItIsOrWhereItCameFrom(t *testing.T) {
	asserted := []string{
		"Remote-User", "Remote-Groups", "Remote-Name", "Remote-Email",
		"X-Client-Cert", "X-SSL-Client-Cert", "X-SSL-Client-DN", "X-SSL-Client-Verify",
		"Ssl-Client-Cert", "Ssl-Client-Verify", "Ssl-Client-Subject-DN", "Ssl-Client-Issuer-DN",
		"X-Client-DN", "X-Remote-User", "X-WEBAUTH-USER", "X-Authenticated-User", "X-Authenticated-Groups",
		"X-Forwarded-Client-Cert", "X-Forwarded-Server", "X-Forwarded-Uri", "X-Forwarded-Method",
		"X-Forwarded-User-Agent", "X-Forwarded-Anything",
	}
	const lie = "forged-by-client"
	request := func(frontendURL string) *http.Request {
		req, err := http.NewRequest("GET", frontendURL+"/x", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range asserted {
			// Set directly: Header.Set would rewrite the underscore spellings.
			req.Header[h] = []string{lie}
			under := strings.ReplaceAll(h, "-", "_")
			req.Header[under] = []string{lie}
		}
		for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
			req.Header[h] = []string{lie}
		}
		req.Header["X-Request-Id"] = []string{"req-1"}
		req.Header["X_Custom_Thing"] = []string{"kept"}
		req.Header["X-Remote-Userland"] = []string{"kept"}
		return req
	}
	check := func(t *testing.T, seen http.Header, want map[string]string) {
		t.Helper()
		for name, values := range seen {
			if strings.Contains(strings.Join(values, ","), lie) {
				t.Errorf("the client's %s reached the application: %q", name, values)
			}
		}
		for name, v := range want {
			if got := strings.Join(seen[http.CanonicalHeaderKey(name)], ","); got != v {
				t.Errorf("%s = %q, want %q", name, got, v)
			}
		}
	}
	unrelated := map[string]string{"X-Request-Id": "req-1", "X_Custom_Thing": "kept", "X-Remote-Userland": "kept"}

	t.Run("route path, and the operator's own headers", func(t *testing.T) {
		route := &ProxyRoute{CustomHeaders: map[string]string{
			"Remote-User": "svc-reports", "X-Forwarded-Server": "edge-1", "X-SSL-Client-Verify": "NONE",
		}}
		var frontendHost string
		seen := runThrough(t, func(target *url.URL) *httputil.ReverseProxy {
			return &httputil.ReverseProxy{Rewrite: proxyRewrite(target, route, nil, "192.0.2.1", "https")}
		}, func(u string) *http.Request {
			r := request(u)
			frontendHost = r.URL.Host
			return r
		})
		want := map[string]string{
			"X-Forwarded-For": "192.0.2.1", "X-Forwarded-Host": frontendHost, "X-Forwarded-Proto": "https",
			"Remote-User": "svc-reports", "X-Forwarded-Server": "edge-1", "X-SSL-Client-Verify": "NONE",
		}
		for k, v := range unrelated {
			want[k] = v
		}
		check(t, seen.header, want)
	})
	t.Run("overlay path", func(t *testing.T) {
		seen := runThrough(t, func(target *url.URL) *httputil.ReverseProxy {
			return &httputil.ReverseProxy{Rewrite: zitiProxyRewrite(target, "u-1", "u@example.test", "U", "staff")}
		}, request)
		check(t, seen.header, unrelated)
	})
}
