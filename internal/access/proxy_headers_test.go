package access

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// Header fidelity (design slice 3c). These tests need no database: the route
// that HostHandler would have put in the request is supplied by the test, and
// the organization is one the request context already names, so handleProxy
// runs its own code from the refusals through to the upstream call.

// unitRouteEngine serves handleProxy for one route, as HostHandler does on an
// application host: the route is in the request context, and so is its
// organization.
func unitRouteEngine(t *testing.T, upstream string) (*httptest.Server, *ProxyRoute) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	route := &ProxyRoute{ID: "route-1", OrgID: "org-1", Name: "app", Enabled: true, ToURL: upstream}
	svc := &Service{logger: zap.NewNop()}
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		ctx := orgctx.With(c.Request.Context(), orgctx.Org{ID: route.OrgID, Slug: "acme"})
		c.Request = c.Request.WithContext(context.WithValue(ctx, applicationRouteKey{}, route))
		c.Next()
	})
	engine.NoRoute(svc.handleProxy)
	srv := httptest.NewServer(engine)
	t.Cleanup(srv.Close)
	return srv, route
}

// hitUpstream is an application that counts the requests it is sent and
// answers "upstream-ok".
type hitUpstream struct {
	srv  *httptest.Server
	hits int
	last *http.Request
}

func newHitUpstream(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) *hitUpstream {
	t.Helper()
	u := &hitUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.hits++
		u.last = r.Clone(context.Background())
		if answer == nil {
			_, _ = io.WriteString(w, "upstream-ok")
			return
		}
		answer(w, r)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

// configureTrustedEdge names the hops the service trusts, for the rest of the
// test; the default (loopback) comes back afterwards.
func configureTrustedEdge(t *testing.T, env string) {
	t.Helper()
	os.Setenv("OIDX_TRUSTED_PROXIES", env)
	middleware.ConfigureTrustedProxies(gin.New(), nil)
	t.Cleanup(func() {
		os.Unsetenv("OIDX_TRUSTED_PROXIES")
		middleware.ConfigureTrustedProxies(gin.New(), nil)
	})
}

func TestTheProxyRefusesTraceAndConnectBeforeAnythingElse(t *testing.T) {
	up := newHitUpstream(t, nil)
	srv, _ := unitRouteEngine(t, up.srv.URL)

	t.Run("a GET the route serves reaches the application", func(t *testing.T) {
		resp, err := http.Get(srv.URL + "/payslips")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || up.hits != 1 {
			t.Fatalf("GET: status %d, upstream hits %d; want 200 and 1", resp.StatusCode, up.hits)
		}
	})

	t.Run("TRACE is refused with 405 and the application is not called", func(t *testing.T) {
		before := up.hits
		req, _ := http.NewRequest(http.MethodTrace, srv.URL+"/payslips", nil)
		req.Header.Set("X-Probe", "echo-me")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("TRACE status = %d, want 405", resp.StatusCode)
		}
		if up.hits != before {
			t.Fatal("TRACE reached the application")
		}
	})

	t.Run("CONNECT is refused with 405 and the application is not called", func(t *testing.T) {
		before := up.hits
		conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "CONNECT payroll.example.test:443 HTTP/1.1\r\nHost: payroll.example.test:443\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		status, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(status, "HTTP/1.1 405") {
			t.Fatalf("CONNECT status line = %q, want 405", strings.TrimSpace(status))
		}
		if up.hits != before {
			t.Fatal("CONNECT reached the application")
		}
	})
}

func TestUpgradeRequestsAreRefusedUnlessTheyAskForAWebSocket(t *testing.T) {
	cases := []struct {
		name    string
		method  string
		header  http.Header
		refused bool
	}{
		{"a WebSocket GET is tunnelled", http.MethodGet, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}, false},
		{"the token is matched without case or other tokens", http.MethodGet, http.Header{"Connection": {"keep-alive, upgrade"}, "Upgrade": {"WebSocket"}}, false},
		{"an Upgrade without the Connection token is not an upgrade", http.MethodGet, http.Header{"Upgrade": {"h2c"}}, false},
		{"h2c is refused", http.MethodGet, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"h2c"}}, true},
		{"an unknown protocol is refused", http.MethodGet, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"foo"}}, true},
		{"a list of protocols is refused", http.MethodGet, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket, h2c"}}, true},
		{"two Upgrade lines are refused", http.MethodGet, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket", "websocket"}}, true},
		{"a WebSocket POST is refused", http.MethodPost, http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}, true},
		{"a Connection: Upgrade with no Upgrade is refused", http.MethodGet, http.Header{"Connection": {"Upgrade"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "/x", nil)
			r.Header = tc.header.Clone()
			status, reason := refuseUnproxyable(r)
			if tc.refused && (status != http.StatusForbidden || reason == "") {
				t.Fatalf("refuseUnproxyable = (%d, %q), want 403 with a reason", status, reason)
			}
			if !tc.refused && status != 0 {
				t.Fatalf("refuseUnproxyable = (%d, %q), want it admitted", status, reason)
			}
		})
	}

	// Through the handler: a refused upgrade never reaches the application,
	// and the WebSocket GET the route allows does.
	up := newHitUpstream(t, nil)
	srv, _ := unitRouteEngine(t, up.srv.URL)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/socket", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "h2c")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || up.hits != 0 {
		t.Fatalf("h2c through the handler: status %d, hits %d; want 403 and 0", resp.StatusCode, up.hits)
	}
}

// A 101 answer is the upgrade the proxy tunnels; it is accepted only for a
// WebSocket the client asked for. The hook is the gate.
func TestAnUnaskedProtocolSwitchIsRefusedByTheResponseHook(t *testing.T) {
	ws := httptest.NewRequest(http.MethodGet, "/socket", nil)
	ws.Header = http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}}
	plain := httptest.NewRequest(http.MethodGet, "/socket", nil)

	switching := func(upgrade, connection string) *http.Response {
		h := http.Header{}
		if upgrade != "" {
			h.Set("Upgrade", upgrade)
		}
		if connection != "" {
			h.Set("Connection", connection)
		}
		return &http.Response{StatusCode: http.StatusSwitchingProtocols, Header: h}
	}
	cases := []struct {
		name    string
		in      *http.Request
		res     *http.Response
		refused bool
	}{
		{"a WebSocket the client asked for is accepted", ws, switching("websocket", "Upgrade"), false},
		{"a plain request answered with 101 is refused", plain, switching("websocket", "Upgrade"), true},
		{"a bare 101 to a WebSocket is refused", ws, switching("", ""), true},
		{"a 101 naming another protocol is refused", ws, switching("foo", "Upgrade"), true},
		{"an ordinary answer passes", ws, &http.Response{StatusCode: http.StatusOK, Header: http.Header{}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hook := applicationResponseHook(httptest.NewRecorder(), tc.in, "app.example.test", &ProxyRoute{}, "http")
			err := hook(tc.res)
			if tc.refused && err == nil {
				t.Fatal("the hook admitted a protocol switch that was not asked for")
			}
			if !tc.refused && err != nil {
				t.Fatalf("the hook refused an admitted answer: %v", err)
			}
		})
	}
}

func TestClientSchemeBelievesTheEdgeOnlyFromATrustedHop(t *testing.T) {
	cases := []struct {
		name    string
		tls     bool
		trusted bool
		proto   string
		want    string
	}{
		{"a TLS connection is https", true, false, "", "https"},
		{"a trusted edge's https is believed", false, true, "https", "https"},
		{"a trusted edge's HTTPS is believed case-folded", false, true, "HTTPS", "https"},
		{"the first element of a list is the edge's answer", false, true, "https, http", "https"},
		{"a trusted edge's http is believed", false, true, "http", "http"},
		{"an untrusted client's https is not believed", false, false, "https", "http"},
		{"a value other than http or https is not forwarded", false, true, "gopher", "http"},
		{"an empty header is http", false, true, "", "http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.tls {
				r.TLS = &tls.ConnectionState{}
			}
			if tc.proto != "" {
				r.Header.Set("X-Forwarded-Proto", tc.proto)
			}
			if got := clientScheme(r, tc.trusted); got != tc.want {
				t.Fatalf("clientScheme = %q, want %q", got, tc.want)
			}
		})
	}
}

// filterSetCookie: the proxy's own cookie name never reaches the browser from
// an application, and a Domain wider than the application's host is removed.
// Everything else is the application's and goes through byte for byte.
func TestSetCookieLinesPassUnlessTheyNameTheProxyOrWidenTheDomain(t *testing.T) {
	const host = "app.example.test"
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"the application's cookie for its own host is unchanged",
			[]string{"sid=abc; Path=/; Domain=app.example.test; Secure; HttpOnly; SameSite=Lax"},
			[]string{"sid=abc; Path=/; Domain=app.example.test; Secure; HttpOnly; SameSite=Lax"}},
		{"an Expires with commas, SameSite=None and Partitioned are unchanged",
			[]string{"tok=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; SameSite=None; Secure; Partitioned"},
			[]string{"tok=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; SameSite=None; Secure; Partitioned"}},
		{"a Domain equal to the host is left alone",
			[]string{"a=1; Domain=app.example.test"},
			[]string{"a=1; Domain=app.example.test"}},
		{"a narrower Domain is left for the browser to refuse",
			[]string{"a=1; Domain=x.app.example.test"},
			[]string{"a=1; Domain=x.app.example.test"}},
		{"an unrelated Domain is left alone",
			[]string{"a=1; Domain=other.test"},
			[]string{"a=1; Domain=other.test"}},
		{"a wider Domain loses its attribute and the rest stays",
			[]string{"a=1; Domain=example.test; Path=/; Secure"},
			[]string{"a=1; Path=/; Secure"}},
		{"a wider Domain is matched without a leading dot or case",
			[]string{"a=1; domain=.Example.Test; Path=/"},
			[]string{"a=1; Path=/"}},
		{"two Domain attributes are both removed when one is wider",
			[]string{"a=1; Domain=app.example.test; Domain=example.test"},
			[]string{"a=1"}},
		{"the proxy's cookie name is dropped",
			[]string{"_openidx_proxy_session=evil; Path=/"},
			nil},
		{"the proxy's cookie name is dropped in another case",
			[]string{"_OpenIDX_Proxy_Session=evil; Path=/"},
			nil},
		{"the proxy's cookie name with leading spaces is dropped",
			[]string{"   _openidx_proxy_session=evil"},
			nil},
		{"a nameless cookie whose value names the proxy's cookie is dropped",
			[]string{"=_openidx_proxy_session=evil; Path=/"},
			nil},
		{"the proxy's host-bound session cookie name is dropped",
			[]string{"__Host-_openidx_proxy_session=evil; Path=/; Secure"},
			nil},
		{"the host-bound name is dropped in another case",
			[]string{"__host-_OPENIDX_proxy_session=evil; Path=/; Secure"},
			nil},
		{"the proxy's pre-login cookie name is dropped in both forms",
			[]string{"_openidx_proxy_login=evil; Path=/", "__Host-_openidx_proxy_login=evil; Path=/; Secure"},
			nil},
		{"the identity provider's sign-in cookie name is dropped in both forms",
			[]string{"openidx_sso=evil; Path=/", "__Host-openidx_sso=evil; Path=/; Secure"},
			nil},
		{"a nameless cookie whose value names the host-bound cookie is dropped",
			[]string{"=__Host-_openidx_proxy_session=evil; Path=/"},
			nil},
		{"an application's own __Host- cookie is kept",
			[]string{"__Host-app=1; Path=/; Secure"},
			[]string{"__Host-app=1; Path=/; Secure"}},
		{"a cookie whose name only starts with the proxy's name is kept",
			[]string{"_openidx_proxy_session_x=1; Path=/"},
			[]string{"_openidx_proxy_session_x=1; Path=/"}},
		{"order is kept across lines and the dropped line is removed",
			[]string{"a=1", "_openidx_proxy_session=x", "b=2; Domain=example.test"},
			[]string{"a=1", "b=2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := filterSetCookie(tc.in, host)
			if len(got) != len(tc.want) {
				t.Fatalf("filterSetCookie = %q, want %q", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("line %d = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

// The same rules on the wire: a request to an application host, through the
// handler, to an application that sets its own cookies and the proxy's.
func TestTheBrowserGetsTheApplicationsCookiesAsSent(t *testing.T) {
	up := newHitUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Set-Cookie", "theme=dark; Path=/; SameSite=Lax")
		h.Add("Set-Cookie", "_openidx_proxy_session=evil; Path=/")
		h.Add("Set-Cookie", "wide=1; Domain=example.test; Path=/")
		h.Add("Set-Cookie", "own=1; Domain=app.example.test; Path=/")
		_, _ = io.WriteString(w, "ok")
	})
	srv, _ := unitRouteEngine(t, up.srv.URL)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.Host = "app.example.test"
	resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	want := []string{
		"theme=dark; Path=/; SameSite=Lax",
		"wide=1; Path=/",
		"own=1; Domain=app.example.test; Path=/",
	}
	got := resp.Header.Values("Set-Cookie")
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("Set-Cookie to the browser = %q, want %q", got, want)
	}
}

// A WebSocket is tunnelled end to end: the application's 101 and the bytes
// both ways. A 101 the client did not ask for does not reach the browser.
func TestAWebSocketIsTunnelledAndAnUnaskedSwitchIsNotForwarded(t *testing.T) {
	hijacking := func(answer string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(buf, answer)
			buf.Flush()
			_, _ = io.Copy(conn, conn)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	const switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSet-Cookie: app=1; Path=/\r\nSet-Cookie: _openidx_proxy_session=x; Path=/\r\n\r\n"

	t.Run("a WebSocket the client asked for is tunnelled", func(t *testing.T) {
		up := hijacking(switching)
		srv, _ := unitRouteEngine(t, up.URL)
		conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		io.WriteString(conn, "GET /socket HTTP/1.1\r\nHost: app.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		r := bufio.NewReader(conn)
		resp, err := http.ReadResponse(r, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("status = %d, want 101", resp.StatusCode)
		}
		if got := resp.Header.Values("Set-Cookie"); strings.Join(got, "|") != "app=1; Path=/" {
			t.Fatalf("Set-Cookie on the 101 = %q, want only the application's", got)
		}
		io.WriteString(conn, "hello")
		buf := make([]byte, 5)
		if _, err := io.ReadFull(r, buf); err != nil || string(buf) != "hello" {
			t.Fatalf("echo through the tunnel = %q, %v", buf, err)
		}
	})

	t.Run("a 101 to a request that asked for no upgrade is refused with 502", func(t *testing.T) {
		up := hijacking("HTTP/1.1 101 Switching Protocols\r\n\r\n")
		srv, _ := unitRouteEngine(t, up.URL)
		resp, err := http.Get(srv.URL + "/plain")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("bare 101 to a plain GET: status %d, want 502", resp.StatusCode)
		}
	})
}

// Fidelity of an ordinary answer: an empty 404 is the application's (no gin
// text), a response without a Content-Type gets none from the proxy, and the
// client's own Accept-Encoding decides on compression.
func TestAnApplicationsAnswerReachesTheBrowserWithItsOwnHeaders(t *testing.T) {
	t.Run("an empty 404 is passed as the application sent it", func(t *testing.T) {
		up := newHitUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		srv, _ := unitRouteEngine(t, up.srv.URL)
		resp, err := http.Get(srv.URL + "/missing")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound || len(body) != 0 {
			t.Fatalf("empty 404: status %d, body %q", resp.StatusCode, body)
		}
		if ct, ok := resp.Header["Content-Type"]; ok {
			t.Fatalf("the proxy added Content-Type %q to an empty answer", ct)
		}
	})

	t.Run("no Content-Type from the application is not sniffed by the proxy", func(t *testing.T) {
		up := newHitUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Content-Type"] = nil // the application sends no type, and net/http does not sniff it
			_, _ = io.WriteString(w, "<html>not sniffed</html>")
		})
		srv, _ := unitRouteEngine(t, up.srv.URL)
		resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Get(srv.URL + "/raw")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if ct, ok := resp.Header["Content-Type"]; ok {
			t.Fatalf("the proxy sniffed Content-Type %q for an application that sent none", ct)
		}
	})

	t.Run("without the client's Accept-Encoding the application's body is not re-encoded", func(t *testing.T) {
		up := newHitUpstream(t, func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				var b bytes.Buffer
				zw := gzip.NewWriter(&b)
				_, _ = zw.Write([]byte("hello"))
				_ = zw.Close()
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write(b.Bytes())
				return
			}
			_, _ = io.WriteString(w, "hello")
		})
		srv, _ := unitRouteEngine(t, up.srv.URL)
		resp, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Get(srv.URL + "/text")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if up.last.Header.Get("Accept-Encoding") != "identity" {
			t.Fatalf("the application saw Accept-Encoding %q, want identity", up.last.Header.Get("Accept-Encoding"))
		}
		if resp.Header.Get("Content-Encoding") != "" || string(body) != "hello" {
			t.Fatalf("body %q with Content-Encoding %q, want the plain body", body, resp.Header.Get("Content-Encoding"))
		}
	})
}

// The scheme the application sees follows the edge that connected to the
// service: the default trusts loopback, and an edge outside the list is not
// believed.
func TestTheApplicationSeesTheSchemeTheTrustedEdgeDeclared(t *testing.T) {
	var seen string
	up := newHitUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("X-Forwarded-Proto")
		_, _ = io.WriteString(w, "ok")
	})
	srv, _ := unitRouteEngine(t, up.srv.URL)
	send := func() string {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/echo", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return seen
	}

	t.Run("loopback is trusted by default, so the edge's https reaches the application", func(t *testing.T) {
		if got := send(); got != "https" {
			t.Fatalf("X-Forwarded-Proto at the application = %q, want https", got)
		}
	})
	t.Run("a hop outside the trusted list cannot set the scheme", func(t *testing.T) {
		configureTrustedEdge(t, "198.51.100.0/24")
		if got := send(); got != "http" {
			t.Fatalf("X-Forwarded-Proto at the application = %q, want http", got)
		}
	})
}
