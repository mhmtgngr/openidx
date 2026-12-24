package access

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// The publish paths register the host's sign-in return address on the one
// access-proxy client. Only a plain host name is written there: a value with
// anything else in it adds no entry, and the answer says so.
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
		return p.publishAs(t, kind, app, p.f.adminA, p.f.orgA, "", strings.Trim(string(sent), `"`), "/")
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

			before = len(addresses(t))
			odd := p.routeHost("odd-"+kind) + `/x","https://unlisted.example.test`
			status, body = publish(t, kind, odd)
			if status != http.StatusOK || !strings.Contains(body, "was not registered") {
				t.Errorf("a host that is not a host name: %d %s, want 200 saying the address was not registered", status, body)
			}
			if got := addresses(t); len(got) != before {
				t.Errorf("a host that is not a host name added %v", got[before:])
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
