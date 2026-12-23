package access

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestRequestBarrierVerdict is the rule of the barrier, header set by header
// set: what a request that carries the proxy's session cookie must look like to
// reach an application.
func TestRequestBarrierVerdict(t *testing.T) {
	named := []string{
		"https://partner.example.test",
		"HTTPS://Upper.Example.Test:443/",
		"https://ports.example.test:8443",
		"*", "null", "https://*.wild.example.test", "https://paths.example.test/app",
	}
	const own = "app.example.test"
	type h = map[string]string
	nav := func(site, dest string) h {
		return h{"Sec-Fetch-Site": site, "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": dest}
	}
	fetch := func(site, origin string) h {
		return h{"Sec-Fetch-Site": site, "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Origin": origin}
	}
	ws := func(extra h) h {
		out := h{"Connection": "Upgrade", "Upgrade": "websocket"}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	const sibling = "https://wiki.example.test"
	cases := []struct {
		name   string
		method string
		header h
		ok     bool
	}{
		{"same-origin POST", "POST", fetch("same-origin", "https://"+own), true},
		{"same-origin websocket", "GET", ws(h{"Sec-Fetch-Site": "same-origin"}), true},
		{"none, a typed address", "GET", nav("none", "document"), true},
		{"cross-site top-level navigation, the return from sign-in", "GET", nav("cross-site", "document"), true},
		{"same-site top-level navigation", "GET", nav("same-site", "document"), true},
		{"named origin POST", "POST", fetch("cross-site", "https://partner.example.test"), true},
		{"named origin fetch GET", "GET", fetch("same-site", "https://partner.example.test"), true},
		{"named origin websocket", "GET", ws(h{"Sec-Fetch-Site": "same-site", "Origin": "https://partner.example.test"}), true},
		{"named origin, entry with case, default port and slash", "POST", fetch("cross-site", "https://upper.example.test"), true},
		{"named origin with its port", "POST", fetch("cross-site", "https://ports.example.test:8443"), true},

		{"sibling fetch GET", "GET", fetch("same-site", sibling), false},
		{"sibling form POST", "POST", h{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Origin": sibling}, false},
		{"sibling frame", "GET", nav("same-site", "iframe"), false},
		{"cross-site frame", "GET", nav("cross-site", "frame"), false},
		{"cross-site embed", "GET", nav("cross-site", "embed"), false},
		{"cross-site object", "GET", nav("cross-site", "object"), false},
		{"cross-site HEAD navigation", "HEAD", nav("cross-site", "document"), false},
		{"sibling websocket", "GET", ws(h{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "websocket", "Origin": sibling}), false},
		{"websocket dressed as a navigation", "GET", ws(nav("cross-site", "document")), false},
		{"cross-site GET with no mode or destination", "GET", h{"Sec-Fetch-Site": "cross-site"}, false},
		{"a site value the rule does not know", "GET", fetch("cross-origin", sibling), false},
		{"sibling OPTIONS", "OPTIONS", fetch("same-site", sibling), false},
		{"the wildcard entry names nothing", "POST", fetch("cross-site", "https://any.example.net"), false},
		{"a wildcard host entry names nothing", "POST", fetch("cross-site", "https://a.wild.example.test"), false},
		{"an entry with a path names nothing", "POST", fetch("cross-site", "https://paths.example.test"), false},
		{"opaque origin", "POST", fetch("cross-site", "null"), false},
		{"named host, wrong scheme", "POST", fetch("cross-site", "http://partner.example.test"), false},
		{"named host, wrong port", "POST", fetch("cross-site", "https://partner.example.test:8443"), false},
		{"named Referer is not a named Origin", "POST", h{"Sec-Fetch-Site": "cross-site", "Referer": "https://partner.example.test/x"}, false},

		// A browser without Fetch Metadata.
		{"no Sec-Fetch, GET", "GET", h{}, true},
		{"no Sec-Fetch, sibling GET passes (residual risk)", "GET", h{"Origin": sibling}, true},
		{"no Sec-Fetch, own Origin POST", "POST", h{"Origin": "https://" + own}, true},
		{"no Sec-Fetch, own Origin with default port", "POST", h{"Origin": "https://" + own + ":443"}, true},
		{"no Sec-Fetch, own Referer POST", "POST", h{"Referer": "https://" + own + "/form"}, true},
		{"no Sec-Fetch, named Origin DELETE", "DELETE", h{"Origin": "https://partner.example.test"}, true},
		{"no Sec-Fetch, named Referer POST", "POST", h{"Referer": "https://partner.example.test/page?x=1"}, true},
		{"no Sec-Fetch, own Origin websocket", "GET", ws(h{"Origin": "https://" + own}), true},

		{"no Sec-Fetch, sibling POST", "POST", h{"Origin": sibling}, false},
		{"no Sec-Fetch, sibling Referer POST", "POST", h{"Referer": sibling + "/x"}, false},
		{"no Sec-Fetch, sibling Origin beside own Referer", "POST", h{"Origin": sibling, "Referer": "https://" + own + "/"}, false},
		{"no Sec-Fetch, POST with neither", "POST", h{}, false},
		{"no Sec-Fetch, opaque Origin", "PUT", h{"Origin": "null"}, false},
		{"no Sec-Fetch, own host over plain HTTP", "POST", h{"Origin": "http://" + own}, false},
		{"no Sec-Fetch, own host, other port", "POST", h{"Origin": "https://" + own + ":8443"}, false},
		{"no Sec-Fetch, CONNECT", "CONNECT", h{}, false},
		{"no Sec-Fetch, sibling websocket", "GET", ws(h{"Origin": sibling}), false},
		{"no Sec-Fetch, websocket with no Origin", "GET", ws(nil), false},
		{"no Sec-Fetch, websocket token in a list", "GET", h{"Connection": "Upgrade", "Upgrade": "foo, WebSocket"}, false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(tc.method, "https://"+own+"/x", nil)
		for k, v := range tc.header {
			r.Header.Set(k, v)
		}
		ok, reason := barrierVerdict(r, own, true, named)
		if ok != tc.ok {
			t.Errorf("%s: passes = %v (%q), want %v", tc.name, ok, reason, tc.ok)
		}
		if !ok && reason == "" {
			t.Errorf("%s: refused without a reason", tc.name)
		}
	}

	// Two Origin headers name nothing.
	r := httptest.NewRequest(http.MethodPost, "https://"+own+"/x", nil)
	r.Header["Origin"] = []string{"https://partner.example.test", sibling}
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	if ok, _ := barrierVerdict(r, own, true, named); ok {
		t.Error("a request with two Origin headers passed")
	}

	// Without TLS the application's own origin is its plain-HTTP one.
	plain := httptest.NewRequest(http.MethodPost, "http://"+own+"/x", nil)
	plain.Header.Set("Origin", "http://"+own)
	if ok, reason := barrierVerdict(plain, own, false, nil); !ok {
		t.Errorf("own origin without TLS: refused (%s)", reason)
	}
}
