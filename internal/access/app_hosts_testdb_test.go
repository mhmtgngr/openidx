package access

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"

	"github.com/openidx/openidx/internal/common/config"
)

// appHostRoute publishes host to up in organization A.
func (p *proxyFlow) appHostRoute(t *testing.T, name, up string, requireAuth bool) (host, id string) {
	t.Helper()
	host = p.routeHost(name)
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, $3, $4, $5) RETURNING id::text`,
		p.f.orgA, name+"-"+p.f.suffix, "https://"+host, up, requireAuth).Scan(&id); err != nil {
		t.Fatalf("seed route: %v", err)
	}
	return host, id
}

// appResponse is one response with its headers, which flowResponse leaves out.
func (p *proxyFlow) appRequest(t *testing.T, method, host, path string, header map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, p.srv.URL+path, nil)
	if err != nil {
		t.Fatalf("build %s %s: %v", method, path, err)
	}
	req.Host = host
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s (Host %s): %v", method, path, host, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

// proxyFramingValue is the value the proxy itself adds for a header of
// serviceHeaders, or "" when the proxy adds none (proxy_headers.go).
func proxyFramingValue(h string) string {
	switch h {
	case "Content-Security-Policy":
		return frameAncestorsCSP
	case "X-Content-Type-Options":
		return "nosniff"
	}
	return ""
}

// serviceHeaders are response headers the access service sets on its own
// surface and an application's host must not carry.
var serviceHeaders = []string{
	"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "X-Xss-Protection",
	"Referrer-Policy", "Permissions-Policy", "Access-Control-Allow-Origin",
	"Access-Control-Allow-Methods", "Access-Control-Allow-Headers",
}

// An application served at its own host name has paths of its own, and several
// have the names of the access service's: /api/..., /health, /metrics,
// /access/.... The access service used to answer those itself, and put its own
// headers on everything the application sent.
func TestAnApplicationHostServesTheApplicationsOwnPaths(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, _ := p.appHostRoute(t, "own-paths", up.srv.URL, true)
	p.issuer.as(p.f.userA, "user-a@example.test")
	cookie, _ := p.signIn(t, host, "")
	session := cookie.Name + "=" + cookie.Value

	paths := []string{
		"/api/v1/access/routes", "/api/v1/access/auth/decide", "/api/v1/access/enroll",
		"/health", "/metrics", "/access/health", "/access/.authz", "/access/.auth",
	}
	for _, path := range paths {
		for _, asked := range []string{host, strings.ToUpper(host) + ":443"} {
			before := up.count()
			resp, body := p.appRequest(t, http.MethodGet, asked, path, map[string]string{"Cookie": session})
			if resp.StatusCode != http.StatusOK || body != "upstream-ok" || up.count() != before+1 {
				t.Errorf("%s on %s: %d %q, want the application's answer", path, asked, resp.StatusCode, body)
				continue
			}
			if got := up.last(t).URL.Path; got != path {
				t.Errorf("%s reached the application as %s", path, got)
			}
			for _, h := range serviceHeaders {
				// The proxy adds its own framing and nosniff headers to an answer
				// that has none (proxy_headers.go); those are not the service's.
				if v := resp.Header.Get(h); v != "" && v != proxyFramingValue(h) {
					t.Errorf("%s on the application host carries the service's %s: %q", path, h, v)
				}
			}
		}
	}

	// An OPTIONS with a session is the application's to answer.
	before := up.count()
	resp, body := p.appRequest(t, http.MethodOptions, host, "/dav/", map[string]string{"Cookie": session})
	if resp.StatusCode != http.StatusOK || body != "upstream-ok" || up.count() != before+1 {
		t.Errorf("OPTIONS with a session: %d %q, want the application's answer", resp.StatusCode, body)
	}

	// The reserved prefix stays the access service's, whatever is under it.
	before = up.count()
	resp, body = p.appRequest(t, http.MethodGet, host, "/access/.auth/session", map[string]string{"Cookie": session})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"user_id"`) {
		t.Errorf("/access/.auth/session: %d %q, want the access service's answer", resp.StatusCode, body)
	}
	for _, path := range []string{"/access/.auth/nothing", "/access/.auth/../health"} {
		resp, body = p.appRequest(t, http.MethodGet, host, path, map[string]string{"Cookie": session})
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d %q, want 404 from the access service", path, resp.StatusCode, body)
		}
	}
	if up.count() != before {
		t.Errorf("the reserved prefix reached the application")
	}

	// The access service's own host is not an application's.
	before = up.count()
	resp, body = p.appRequest(t, http.MethodGet, p.ownHost, "/api/v1/access/routes", map[string]string{"Cookie": session})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("the route API on the service's own host: %d %q, want 401", resp.StatusCode, body)
	}
	resp, body = p.appRequest(t, http.MethodGet, p.ownHost, "/health", nil)
	if body != "access-service" || resp.Header.Get("X-Frame-Options") == "" {
		t.Errorf("/health on the service's own host: %d %q, want the service's answer and headers", resp.StatusCode, body)
	}
	if up.count() != before {
		t.Errorf("a request on the service's own host reached the application")
	}
}

// A route on one of OpenIDX's own origins does not take the access service's
// own paths there: an administrator of one organization could otherwise
// receive the console's API calls, bearer tokens included.
func TestARouteOnOpenIDXsOwnOriginDoesNotTakeItsPaths(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, _ := p.appHostRoute(t, "console", up.srv.URL, false)

	_, body := p.appRequest(t, http.MethodGet, host, "/health", nil)
	if body != "upstream-ok" {
		t.Fatalf("before the host is a platform origin: /health answered %q, want the application", body)
	}
	for name, set := range map[string]func(*config.Config){
		"PUBLIC_BASE_URL":         func(c *config.Config) { c.PublicBaseURL = "https://" + host },
		"ACCESS_PROXY_DOMAIN":     func(c *config.Config) { c.AccessProxyDomain = strings.ToUpper(host) },
		"APISIX_FORWARD_AUTH_URI": func(c *config.Config) { c.APISIXForwardAuthURI = "http://" + host + ":8007/api/v1/access/auth/decide" },
	} {
		saved := *p.svc.config
		set(p.svc.config)
		for _, asked := range []string{host, host + ".", host + ":8007"} {
			before := up.count()
			_, body = p.appRequest(t, http.MethodGet, asked, "/health", nil)
			if body != "access-service" || up.count() != before {
				t.Errorf("%s names %s: /health on %s answered %q, want the access service", name, host, asked, body)
			}
		}
		*p.svc.config = saved
	}
}

// The service-wide middleware, the general rate limit among it, is not on an
// application host's chain.
func TestTheServicesMiddlewareIsNotOnApplicationHosts(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, _ := p.appHostRoute(t, "limited", up.srv.URL, false)
	limited := gin.New()
	limited.Use(func(c *gin.Context) { c.AbortWithStatus(http.StatusTooManyRequests) })
	srv := httptest.NewServer(p.svc.HostHandler(limited, nil, gin.Recovery()))
	defer srv.Close()
	p.srv = srv

	if resp, body := p.appRequest(t, http.MethodGet, host, "/", nil); resp.StatusCode != http.StatusOK || body != "upstream-ok" {
		t.Errorf("on the application host: %d %q, want the application", resp.StatusCode, body)
	}
	for _, h := range []string{p.ownHost, p.routeHost("unpublished")} {
		if resp, _ := p.appRequest(t, http.MethodGet, h, "/", nil); resp.StatusCode != http.StatusTooManyRequests {
			t.Errorf("on %s: %d, want the service's chain", h, resp.StatusCode)
		}
	}
}

// Without a session, a request no person can follow a redirect for gets a 401
// that says so, and a navigation is still sent to sign in. Neither reaches the
// application.
func TestOnlyANavigationIsSentToSignIn(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, _ := p.appHostRoute(t, "signin", up.srv.URL, true)

	cases := []struct {
		name       string
		method     string
		header     map[string]string
		navigation bool
	}{
		{"a navigation", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, true},
		{"a navigation in a frame", "GET", map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}, true},
		{"a document request", "GET", map[string]string{"Sec-Fetch-Dest": "document"}, true},
		{"a form post that navigates", "POST", map[string]string{"Sec-Fetch-Mode": "navigate"}, true},
		{"a browser without Sec-Fetch", "GET", map[string]string{"Accept": "text/html,*/*;q=0.8"}, true},
		{"a fetch that asks for HTML", "GET", map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Accept": "text/html"}, false},
		{"an XHR", "GET", map[string]string{"Accept": "application/json", "X-Requested-With": "XMLHttpRequest"}, false},
		{"a GET that names no type", "GET", map[string]string{"Accept": "*/*"}, false},
		{"a POST without Sec-Fetch", "POST", map[string]string{"Accept": "text/html"}, false},
		{"a WebSocket upgrade", "GET", map[string]string{"Sec-Fetch-Mode": "websocket", "Connection": "Upgrade", "Upgrade": "websocket"}, false},
		{"an OPTIONS that is no preflight", "OPTIONS", map[string]string{"Origin": "https://other.example.test"}, false},
	}
	for _, tc := range cases {
		resp, body := p.appRequest(t, tc.method, host, "/reports?x=1", tc.header)
		marker := resp.Header.Get(sessionRequiredHeader)
		if tc.navigation {
			if resp.StatusCode != http.StatusFound || marker != "" ||
				resp.Header.Get("Location") != "/access/.auth/login?redirect_url=%2Freports%3Fx%3D1" {
				t.Errorf("%s: %d %q marker %q, want the redirect to sign in", tc.name, resp.StatusCode, resp.Header.Get("Location"), marker)
			}
			continue
		}
		if resp.StatusCode != http.StatusUnauthorized || marker == "" || resp.Header.Get("Location") != "" ||
			!strings.Contains(body, "session_required") {
			t.Errorf("%s: %d %q marker %q, want a 401 with the marker", tc.name, resp.StatusCode, body, marker)
		}
	}
	if up.count() != 0 {
		t.Errorf("%d requests without a session reached the application", up.count())
	}

	// With a session the same XHR is the application's.
	p.issuer.as(p.f.userA, "user-a@example.test")
	cookie, _ := p.signIn(t, host, "")
	resp, body := p.appRequest(t, http.MethodGet, host, "/reports",
		map[string]string{"Cookie": cookie.Name + "=" + cookie.Value, "Accept": "application/json"})
	if resp.StatusCode != http.StatusOK || body != "upstream-ok" || resp.Header.Get(sessionRequiredHeader) != "" {
		t.Errorf("the XHR with a session: %d %q, want the application's answer", resp.StatusCode, body)
	}
}

// A preflight carries no cookie, so the route says who answers it: nobody (the
// default), the proxy from the route's list, or the application.
func TestAPreflightWithoutASessionIsTheRoutesToDecide(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	const listed, unlisted = "https://portal.example.test", "https://evil.example.test"
	preflight := func(origin string) map[string]string {
		return map[string]string{
			"Origin": origin, "Access-Control-Request-Method": "PUT",
			"Access-Control-Request-Headers": "content-type, x-app",
			"Authorization":                  "Basic c29tZW9uZTpzZWNyZXQ=",
			"Cookie":                         "theme=dark",
			"X-Http-Method-Override":         "DELETE",
		}
	}
	routeWith := func(name, mode string) string {
		host, id := p.appHostRoute(t, name, up.srv.URL, true)
		if mode != "" {
			p.exec(t, `UPDATE proxy_routes SET cors_preflight_mode = $1, cors_allowed_origins = $2 WHERE id = $3::uuid`,
				mode, `["`+listed+`"]`, id)
		} else {
			// The list alone, which routes may carry already, changes nothing.
			p.exec(t, `UPDATE proxy_routes SET cors_allowed_origins = $1 WHERE id = $2::uuid`, `["`+listed+`"]`, id)
		}
		return host
	}
	refused := func(t *testing.T, host string, header map[string]string) {
		t.Helper()
		before := up.count()
		resp, body := p.appRequest(t, http.MethodOptions, host, "/api/items", header)
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("Origin %q on %s: %d %q, want a refusal", header["Origin"], host, resp.StatusCode, body)
		}
		if v := resp.Header.Get("Access-Control-Allow-Origin"); v != "" {
			t.Errorf("a refused preflight allows %q", v)
		}
		if up.count() != before {
			t.Errorf("a refused preflight reached the application")
		}
	}

	t.Run("refuse by default", func(t *testing.T) {
		host := routeWith("preflight-default", "")
		refused(t, host, preflight(listed))
		refused(t, host, preflight(unlisted))
	})

	t.Run("the proxy answers", func(t *testing.T) {
		host := routeWith("preflight-proxy", "proxy")
		before := up.count()
		resp, body := p.appRequest(t, http.MethodOptions, host, "/api/items", preflight(listed))
		want := map[string]string{
			"Access-Control-Allow-Origin":      listed,
			"Access-Control-Allow-Credentials": "true",
			"Access-Control-Allow-Methods":     "PUT",
			"Access-Control-Allow-Headers":     "content-type, x-app",
		}
		if resp.StatusCode != http.StatusNoContent {
			t.Errorf("a listed origin: %d %q, want 204", resp.StatusCode, body)
		}
		for k, v := range want {
			if got := resp.Header.Get(k); got != v {
				t.Errorf("%s = %q, want %q", k, got, v)
			}
		}
		if !strings.Contains(resp.Header.Get("Vary"), "Origin") {
			t.Errorf("Vary = %q, want Origin in it", resp.Header.Get("Vary"))
		}
		if up.count() != before {
			t.Errorf("a preflight the proxy answers reached the application")
		}
		refused(t, host, preflight(unlisted))
		refused(t, host, preflight("null"))
		refused(t, host, preflight(listed+".evil.example.test"))
		// Not a preflight: no requested method, or no origin.
		refused(t, host, map[string]string{"Origin": listed})
		refused(t, host, map[string]string{"Access-Control-Request-Method": "PUT"})
	})

	t.Run("the application answers", func(t *testing.T) {
		host := routeWith("preflight-forward", "forward")
		before := up.count()
		resp, body := p.appRequest(t, http.MethodOptions, host, "/api/items", preflight(listed))
		if resp.StatusCode != http.StatusOK || body != "upstream-ok" || up.count() != before+1 {
			t.Fatalf("a listed origin: %d %q, want the application's answer", resp.StatusCode, body)
		}
		got := up.last(t)
		if got.Method != http.MethodOptions || got.Header.Get("Origin") != listed ||
			got.Header.Get("Access-Control-Request-Method") != "PUT" ||
			got.Header.Get("Access-Control-Request-Headers") != "content-type, x-app" {
			t.Errorf("the application received %s %v", got.Method, got.Header)
		}
		// Nothing that could act as a credential or turn the preflight into
		// another request goes with it, and no identity is asserted.
		for _, h := range []string{"Authorization", "Cookie", "X-Http-Method-Override", "X-Forwarded-User", "X-Forwarded-Email"} {
			if v := got.Header.Get(h); v != "" {
				t.Errorf("the forwarded preflight carries %s: %q", h, v)
			}
		}
		refused(t, host, preflight(unlisted))
		refused(t, host, map[string]string{"Origin": listed})
	})
}

// A WebSocket upgrade goes through the application host's chain.
func TestAWebSocketUpgradeOnAnApplicationHost(t *testing.T) {
	p := newProxyFlow(t)
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		if kind, msg, err := conn.ReadMessage(); err == nil {
			_ = conn.WriteMessage(kind, msg)
		}
	}))
	defer echo.Close()
	host, _ := p.appHostRoute(t, "socket", echo.URL, true)
	p.issuer.as(p.f.userA, "user-a@example.test")
	cookie, _ := p.signIn(t, host, "")
	url := "ws" + strings.TrimPrefix(p.srv.URL, "http") + "/api/v1/access/stream"

	conn, resp, err := websocket.DefaultDialer.Dial(url, http.Header{"Host": {host}, "Cookie": {cookie.Name + "=" + cookie.Value}})
	if err != nil {
		t.Fatalf("upgrade with a session: %v (%v)", err, resp)
	}
	defer conn.Close()
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := conn.ReadMessage(); err != nil || string(msg) != "ping" {
		t.Errorf("echo: %q %v", msg, err)
	}
	if _, resp, err := websocket.DefaultDialer.Dial(url, http.Header{"Host": {host}}); err == nil || resp == nil ||
		resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("upgrade without a session: %v %v, want 401", resp, err)
	}
}

func (p *proxyFlow) exec(t *testing.T, sql string, args ...interface{}) {
	t.Helper()
	if _, err := p.f.db.Pool.Exec(p.f.ctx, sql, args...); err != nil {
		t.Fatalf("exec: %v", err)
	}
}
