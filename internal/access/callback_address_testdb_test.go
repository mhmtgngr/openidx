package access

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// The publish paths register the host's sign-in return address on the one
// access-proxy client. A public host is a plain host name with an optional
// port: a publish of anything else is refused.
func TestThePublishPathsRegisterOnlyAPlainHostName(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)

	addresses := func(t *testing.T) []string {
		t.Helper()
		var uris []string
		if err := json.Unmarshal([]byte(scalarText(t, p,
			`SELECT redirect_uris::text FROM oauth_clients WHERE client_id = 'access-proxy'`)), &uris); err != nil {
			t.Fatal(err)
		}
		return uris
	}
	publish := func(t *testing.T, kind, host string) (int, string) {
		t.Helper()
		stored := ""
		if kind == "consolidate" {
			stored = host
		}
		app := seedPublishedApp(t, p, p.f.orgA, kind+"-"+host, upstream.srv.URL, stored, "/")
		if kind == "publish" {
			body, err := json.Marshal(map[string]any{"path_ids": []string{}, "from_url_prefix": host})
			if err != nil {
				t.Fatal(err)
			}
			resp, out := p.send(t, http.MethodPost, proxyFlowDomain, "/api/v1/access/apps/"+app+"/publish",
				p.asAdmin(t, p.f.adminA, p.f.orgA, ""), string(body))
			return resp.StatusCode, out
		}
		sent, err := json.Marshal(host)
		if err != nil {
			t.Fatal(err)
		}
		return p.publishAs(t, kind, app, p.f.adminA, p.f.orgA, "", strings.TrimSuffix(strings.TrimPrefix(string(sent), `"`), `"`), "/")
	}

	for _, kind := range []string{"publish-app", "publish", "consolidate"} {
		t.Run(kind, func(t *testing.T) {
			before := len(addresses(t))
			good := p.routeHost("plain-" + kind)
			status, body := publish(t, kind, good)
			if status != http.StatusOK || strings.Contains(body, "not registered") {
				t.Fatalf("a plain host: %d %s", status, body)
			}
			if got := addresses(t); len(got) != before+1 || got[len(got)-1] != "https://"+good+"/access/.auth/callback" {
				t.Fatalf("a plain host: the client holds %v", got)
			}

			// A port is part of a plain host.
			before = len(addresses(t))
			ported := p.routeHost("port-"+kind) + ":8443"
			status, body = publish(t, kind, ported)
			if status != http.StatusOK || strings.Contains(body, "not registered") {
				t.Fatalf("a host with a port: %d %s", status, body)
			}
			if got := addresses(t); len(got) != before+1 || got[len(got)-1] != "https://"+ported+"/access/.auth/callback" {
				t.Fatalf("a host with a port: the client holds %v", got)
			}

			// Anything else in the value is refused, and nothing is stored.
			stored := func() (int, int, int) {
				return countOf(t, p, `SELECT count(*) FROM proxy_routes`),
					countOf(t, p, `SELECT count(*) FROM applications`), len(addresses(t))
			}
			host := p.routeHost("odd-" + kind)
			for _, odd := range []string{host + "/x", host + "?x=1", "user@" + host,
				strings.Replace(host, ".", " ", 1), host + `"`} {
				routes, apps, uris := stored()
				status, body = publish(t, kind, odd)
				if status != http.StatusBadRequest || !strings.Contains(body, fromURLRefusedCode) ||
					!strings.Contains(body, "not a host name") {
					t.Errorf("public host %q: %d %s, want 400 %s", odd, status, body, fromURLRefusedCode)
				}
				if r, a, u := stored(); r != routes || a != apps || u != uris {
					t.Errorf("public host %q stored routes %d->%d, applications %d->%d, addresses %d->%d",
						odd, routes, r, apps, a, uris, u)
				}
			}
		})
	}
}

func TestOnlyAPlainHostNameIsASignInReturnHost(t *testing.T) {
	for _, host := range []string{"app.example.com", "App-1.Example.test", "app.example.com:8443", "app.example.com.", "localhost:8007"} {
		if !plainCallbackHost.MatchString(host) {
			t.Errorf("%q is a host name", host)
		}
	}
	for _, host := range []string{"", `a.example.com","https://b.example.test`, "a.example.com/path", "a.example.com?x=1",
		"a.example.com#f", "u@a.example.com", "*.example.com", "a b.example.com", `a\.example.com`, "a_b.example.com",
		"a.example.com:", "a.example.com:port", ".example.com", "a..example.com"} {
		if plainCallbackHost.MatchString(host) {
			t.Errorf("%q is not a plain host name", host)
		}
	}
}
