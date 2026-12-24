package access

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// rawProxyRequest writes the request line exactly as given: a client library
// would clean or re-encode some of these spellings.
func (f *ruleInputsFixture) rawProxyRequest(t *testing.T, target, accept string) (int, string) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(f.proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := "GET " + target + " HTTP/1.1\r\nHost: " + f.host + "\r\nCookie: " + plainSessionName + "=" + f.cookie +
		"\r\nAccept: " + accept + "\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// Under an exclusion and under an anchored allow-list, another spelling of a
// path is refused on both proxy paths and never reaches the application; plain
// spellings pass; and a route whose rule does not read the path forwards every
// spelling as sent.
func TestAPathRuleCannotBePassedByAnotherSpelling(t *testing.T) {
	f := newRuleInputsFixture(t, []string{"staff"})
	var mu sync.Mutex
	var seen []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.RequestURI)
		mu.Unlock()
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(upstream.Close)
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE proxy_routes SET to_url = $1 WHERE id = $2::uuid`, upstream.URL, f.routeID); err != nil {
		t.Fatal(err)
	}
	received := func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := seen
		seen = nil
		return out
	}

	cases := []struct {
		name, rule      string
		refused, passed []string
	}{
		{"exclusion", `NOT request.path matches "^/admin(/|\?|$)"`,
			[]string{"/%61dmin", "/adm%69n", "//admin", "/./admin", "/x/../admin", "/x/%2e%2e/admin",
				"/%2e/admin", "/%5cadmin", "/x%5C..%5Cadmin", "/%2fadmin", "/x%2F..%2Fadmin", "/admin%00",
				"/admin;x", "/admin%3Bx", "/%2561dmin"},
			[]string{"/reports", "/api/items", "/api/a%20b", "/caf%C3%A9", "/reports?next=//a/../b&x=%2F%3B%00"}},
		{"anchored allow", `request.path matches "^/api/"`,
			[]string{"/api/../admin", "/api/%2e%2e/admin", "/api/.%2E/admin", "/api//admin", "/api/..;/admin",
				"/api/%2E%2E%2Fadmin", "/api/..%5cadmin", "/api/%2561"},
			[]string{"/api/items", "/api/a%20b", "/api/caf%C3%A9", "/api/items?next=//a/../b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.setRule(t, tc.rule)
			for _, target := range tc.refused {
				code, body := f.rawProxyRequest(t, target, "application/json")
				if got := received(); code != http.StatusForbidden || !strings.Contains(body, `"code":"ambiguous_path"`) || len(got) != 0 {
					t.Errorf("proxy %s: %d %q, upstream got %q; want 403 ambiguous_path and nothing upstream", target, code, body, got)
				}
				w := f.decideAnswer(f.edgeHeaders(http.MethodGet, target))
				if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"code":"ambiguous_path"`) {
					t.Errorf("decide %s: %d %q, want 403 ambiguous_path", target, w.Code, w.Body.String())
				}
			}
			for _, target := range tc.passed {
				code, body := f.rawProxyRequest(t, target, "application/json")
				if got := received(); code != http.StatusOK || len(got) != 1 || got[0] != target {
					t.Errorf("proxy %s: %d %q, upstream got %q; want it forwarded as sent", target, code, body, got)
				}
				if w := f.decideAnswer(f.edgeHeaders(http.MethodGet, target)); w.Code != http.StatusOK {
					t.Errorf("decide %s: %d %q, want 200", target, w.Code, w.Body.String())
				}
			}
		})
	}

	// net/url re-escapes a raw '"' or '#', and then decodes the %2F beside it:
	// the target the client sent is judged as well as the one carried on.
	t.Run("the target as sent", func(t *testing.T) {
		for rule, targets := range map[string][]string{
			cases[0].rule: {"/admin#x", `/x%2F..%2Fadmin"`},
			cases[1].rule: {`/api%2Fadmin"`, "/api/items#x"},
		} {
			f.setRule(t, rule)
			for _, target := range targets {
				code, body := f.rawProxyRequest(t, target, "application/json")
				if got := received(); code != http.StatusForbidden || !strings.Contains(body, `"code":"ambiguous_path"`) || len(got) != 0 {
					t.Errorf("proxy %s: %d %q, upstream got %q; want 403 ambiguous_path and nothing upstream", target, code, body, got)
				}
				if w := f.decideAnswer(f.edgeHeaders(http.MethodGet, target)); w.Code != http.StatusForbidden {
					t.Errorf("decide %s: %d, want 403", target, w.Code)
				}
			}
		}
		// The absolute form of a plain path is that path.
		f.setRule(t, cases[1].rule)
		code, body := f.rawProxyRequest(t, "http://"+f.host+"/api/items?q=1", "application/json")
		if got := received(); code != http.StatusOK || len(got) != 1 || got[0] != "/api/items?q=1" {
			t.Errorf("absolute form: %d %q, upstream got %q; want it forwarded", code, body, got)
		}
		code, body = f.rawProxyRequest(t, "http://"+f.host+`/api%2Fadmin"`, "application/json")
		if got := received(); code != http.StatusForbidden || len(got) != 0 {
			t.Errorf("absolute form, encoded slash: %d %q, upstream got %q; want 403", code, body, got)
		}
	})

	t.Run("a navigation gets the refusal page", func(t *testing.T) {
		f.setRule(t, `NOT request.path matches "^/admin"`)
		code, body := f.rawProxyRequest(t, "/%61dmin", "text/html")
		if got := received(); code != http.StatusForbidden || !strings.Contains(body, "<!DOCTYPE html>") || len(got) != 0 {
			t.Errorf("navigation: %d %q, upstream got %q; want the 403 page", code, body, got)
		}
	})

	for _, rule := range []string{"", `request.method == "GET" AND user.roles in ["staff"]`} {
		t.Run("no path rule "+rule, func(t *testing.T) {
			f.setRule(t, rule)
			for _, target := range append(append([]string{}, cases[0].refused...), cases[1].refused...) {
				code, body := f.rawProxyRequest(t, target, "application/json")
				if got := received(); code != http.StatusOK || len(got) != 1 || got[0] != target {
					t.Errorf("proxy %s: %d %q, upstream got %q; want it forwarded as sent", target, code, body, got)
				}
				if w := f.decideAnswer(f.edgeHeaders(http.MethodGet, target)); w.Code != http.StatusOK {
					t.Errorf("decide %s: %d, want 200", target, w.Code)
				}
			}
		})
	}
}

// decideAnswer is forwardAuth with the whole answer.
func (f *ruleInputsFixture) decideAnswer(h http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/decide", nil)
	for k, v := range h {
		req.Header[k] = v
	}
	req.AddCookie(&http.Cookie{Name: plainSessionName, Value: f.cookie})
	w := httptest.NewRecorder()
	f.decide.ServeHTTP(w, req)
	return w
}
