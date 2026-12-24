package access

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A route's inline policy binds whether or not the route asks for sign-in. A
// route with require_auth=false was forwarded without its rule being read, so a
// rule on the path or the method, which the console shows, did nothing.

// anonymous sends one request with no cookie to the built-in proxy.
func (f *ruleInputsFixture) anonymous(t *testing.T, method, target, body string, extra http.Header) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, f.proxy.URL+target, rd)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = f.host
	for k, v := range extra {
		req.Header[k] = v
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// anonymousDecide is the edge's decide request with no cookie.
func (f *ruleInputsFixture) anonymousDecide(h http.Header) (int, string) {
	req := httptest.NewRequest(http.MethodGet, "/decide", nil)
	for k, v := range h {
		req.Header[k] = v
	}
	w := httptest.NewRecorder()
	f.decide.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

func (f *ruleInputsFixture) exec(t *testing.T, query string, args ...interface{}) {
	t.Helper()
	if _, err := f.db.Pool.Exec(f.ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestAnAnonymousRoutesRuleBindsOnBothProxyPaths(t *testing.T) {
	f := newRuleInputsFixture(t, []string{"staff"})
	f.exec(t, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, f.routeID)
	type req struct{ method, target string }
	cases := []struct {
		name, rule, code string
		allow, refuse    []req
	}{
		{name: "no rule", allow: []req{{"GET", "/admin"}, {"DELETE", "/x"}}},
		{name: "path", rule: `NOT request.path matches "^/admin(/|\?|$)"`,
			allow: []req{{"GET", "/reports"}}, refuse: []req{{"GET", "/admin/users"}}},
		{name: "method", rule: `request.method != "DELETE"`,
			allow: []req{{"GET", "/reports"}}, refuse: []req{{"DELETE", "/reports"}}},
		{name: "a role, which nobody without a session has", rule: `user.roles in ["staff"]`,
			refuse: []req{{"GET", "/"}, {"GET", "/reports"}}},
		{name: "an ambiguous spelling", rule: `NOT request.path matches "^/admin"`, code: codeAmbiguousPath,
			allow: []req{{"GET", "/reports"}}, refuse: []req{{"GET", "//admin"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.setRule(t, tc.rule)
			for _, r := range tc.allow {
				before := f.hits.Load()
				if code, body := f.anonymous(t, r.method, r.target, "", nil); code != http.StatusOK || f.hits.Load() != before+1 {
					t.Errorf("proxy %s %s: %d %q, want the upstream", r.method, r.target, code, body)
				}
				if code, body := f.anonymousDecide(f.edgeHeaders(r.method, r.target)); code != http.StatusOK {
					t.Errorf("decide %s %s: %d %q, want 200", r.method, r.target, code, body)
				}
			}
			for _, r := range tc.refuse {
				before := f.hits.Load()
				// A navigation is refused too, never sent to sign in.
				for _, h := range []http.Header{nil, {"Accept": {"text/html"}}} {
					code, body := f.anonymous(t, r.method, r.target, "", h)
					if code != http.StatusForbidden || f.hits.Load() != before {
						t.Errorf("proxy %s %s: %d %q, want 403 and no upstream", r.method, r.target, code, body)
					}
					if h == nil && (!strings.Contains(body, "no one is signed in") || !strings.Contains(body, tc.code)) {
						t.Errorf("proxy %s %s answered %q", r.method, r.target, body)
					}
				}
				code, body := f.anonymousDecide(f.edgeHeaders(r.method, r.target))
				if code != http.StatusForbidden || !strings.Contains(body, "no one is signed in") || !strings.Contains(body, tc.code) {
					t.Errorf("decide %s %s: %d %q, want 403", r.method, r.target, code, body)
				}
			}
		})
	}

	// A cookie changes nothing: the route reads no session, so nobody has a role.
	f.setRule(t, `user.roles in ["staff"]`)
	before := f.hits.Load()
	if code, body := f.proxyRequest(t, http.MethodGet, "/reports", nil); code != http.StatusForbidden || f.hits.Load() != before {
		t.Errorf("with a cookie on an anonymous route: %d %q, want 403", code, body)
	}

	// The edge that states nothing about the request is refused by a rule on it.
	f.setRule(t, `request.method != "DELETE"`)
	if code, body := f.anonymousDecide(http.Header{"X-Forwarded-Host": {f.host}}); code != http.StatusForbidden {
		t.Errorf("decide with no method stated: %d %q, want 403", code, body)
	}

	// A signed-in route is judged on the person, as before.
	f.exec(t, `UPDATE proxy_routes SET require_auth = true WHERE id = $1::uuid`, f.routeID)
	f.setRule(t, `user.roles in ["staff"]`)
	if code, body := f.proxyRequest(t, http.MethodGet, "/reports", nil); code != http.StatusOK {
		t.Errorf("signed-in route: %d %q, want 200", code, body)
	}
}

// A preflight forwarded to the application is judged on its path and on the
// method it asks for, so a rule that denies DELETE on /admin is not probed
// around, and a rule that allows GET does not break the browser's preflight.
func TestAForwardedPreflightIsHeldToTheRoutesRule(t *testing.T) {
	f := newRuleInputsFixture(t, []string{"staff"})
	// The last request's header and body as the application received them.
	var reached atomic.Int32
	var gotHeader, gotBody atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotHeader.Store(r.Header.Get("X-Custom-Thing"))
		gotBody.Store(string(b))
		reached.Add(1)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(up.Close)
	const origin = "https://spa.example.test"
	f.exec(t, `UPDATE proxy_routes SET to_url = $2, cors_preflight_mode = 'forward',
		cors_allowed_origins = $3::jsonb WHERE id = $1::uuid`, f.routeID, up.URL, `["`+origin+`"]`)
	ask := func(method string) http.Header {
		return http.Header{"Origin": {origin}, "Access-Control-Request-Method": {method}}
	}
	for _, requireAuth := range []bool{true, false} {
		f.exec(t, `UPDATE proxy_routes SET require_auth = $2 WHERE id = $1::uuid`, f.routeID, requireAuth)
		for _, tc := range []struct {
			rule, asks, target string
			want               int
		}{
			{"", "DELETE", "/admin", http.StatusOK},
			{`NOT (request.method == "DELETE" AND request.path matches "^/admin")`, "DELETE", "/admin", http.StatusForbidden},
			{`NOT (request.method == "DELETE" AND request.path matches "^/admin")`, "delete", "/admin", http.StatusForbidden},
			{`NOT (request.method == "DELETE" AND request.path matches "^/admin")`, "GET", "/admin", http.StatusOK},
			{`request.method in ["GET","HEAD"]`, "GET", "/reports", http.StatusOK},
			{`request.method in ["GET","HEAD"]`, "PUT", "/reports", http.StatusForbidden},
			{`NOT request.path matches "^/admin"`, "GET", "/admin", http.StatusForbidden},
			{`user.roles in ["staff"]`, "GET", "/reports", http.StatusForbidden},
		} {
			f.setRule(t, tc.rule)
			before := reached.Load()
			code, body := f.anonymous(t, http.MethodOptions, tc.target, "", ask(tc.asks))
			n := reached.Load() - before
			if code != tc.want || (tc.want == http.StatusOK) != (n == 1) {
				t.Errorf("require_auth=%t rule %q, preflight asking %s %s: %d %q (reached %d), want %d",
					requireAuth, tc.rule, tc.asks, tc.target, code, body, n, tc.want)
			}
		}
	}

	// What a rule admits as the asked method reaches the application as a bare
	// preflight: a crafted one carries no body and no header of its own.
	f.setRule(t, `request.method == "GET"`)
	h := ask("GET")
	h.Set("X-Custom-Thing", "sent")
	if code, body := f.anonymous(t, http.MethodOptions, "/reports", "payload", h); code != http.StatusOK {
		t.Fatalf("preflight: %d %q", code, body)
	}
	if gotHeader.Load() != "" || gotBody.Load() != "" {
		t.Errorf("the application got header %q and body %q", gotHeader.Load(), gotBody.Load())
	}
	// An OPTIONS that is not a preflight is judged as OPTIONS.
	if code, _ := f.anonymous(t, http.MethodOptions, "/reports", "", nil); code != http.StatusForbidden {
		t.Errorf("plain OPTIONS under a GET rule: %d, want 403", code)
	}
}
