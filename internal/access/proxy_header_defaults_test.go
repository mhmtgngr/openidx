package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"
)

const frameAncestorsValue = "frame-ancestors 'self'"

// hookAnswer runs the response hook on an answer the application sent with
// header, under scheme and route, and returns the headers the browser gets from
// the proxy's side of it: the response's own, and the writer's.
func hookAnswer(t *testing.T, route *ProxyRoute, scheme string, status int, header http.Header) (http.Header, http.Header) {
	t.Helper()
	in := httptest.NewRequest(http.MethodGet, "https://app.example.test/page", nil)
	w := httptest.NewRecorder()
	hook := applicationResponseHook(w, in, "app.example.test", route, scheme)
	res := &http.Response{StatusCode: status, Header: header, Request: in}
	if err := hook(res); err != nil {
		t.Fatalf("the hook refused an ordinary answer: %v", err)
	}
	return res.Header, w.Header()
}

func silentOrigin() http.Header {
	return http.Header{"Content-Type": {"text/html"}}
}

// The proxy adds HSTS over HTTPS, and framing and sniffing headers the
// application did not send, unless the route switches them off.
func TestTheProxyAddsTheHeadersTheApplicationDidNotSend(t *testing.T) {
	cases := []struct {
		name       string
		route      *ProxyRoute
		scheme     string
		header     http.Header
		wantHSTS   string
		wantCSP    []string
		wantNosnif string
	}{
		{"https and a silent application gets all three", &ProxyRoute{}, "https", silentOrigin(),
			"max-age=31536000", []string{frameAncestorsValue}, "nosniff"},
		{"http gets no HSTS but still the other two", &ProxyRoute{}, "http", silentOrigin(),
			"", []string{frameAncestorsValue}, "nosniff"},
		{"a CSP without frame-ancestors is kept and framing is added beside it", &ProxyRoute{}, "https",
			http.Header{"Content-Security-Policy": {"default-src 'self'"}},
			"max-age=31536000", []string{"default-src 'self'", frameAncestorsValue}, "nosniff"},
		{"a CSP with its own frame-ancestors is left alone", &ProxyRoute{}, "https",
			http.Header{"Content-Security-Policy": {"default-src 'self'; frame-ancestors 'none'"}},
			"max-age=31536000", []string{"default-src 'self'; frame-ancestors 'none'"}, "nosniff"},
		{"frame-ancestors in a second CSP line counts", &ProxyRoute{}, "https",
			http.Header{"Content-Security-Policy": {"default-src 'self'", "frame-ancestors https://portal.example.test"}},
			"max-age=31536000", []string{"default-src 'self'", "frame-ancestors https://portal.example.test"}, "nosniff"},
		{"a report-only CSP does not count as the application's framing", &ProxyRoute{}, "https",
			http.Header{"Content-Security-Policy-Report-Only": {"frame-ancestors 'none'"}},
			"max-age=31536000", []string{frameAncestorsValue}, "nosniff"},
		{"X-Frame-Options from the application is the framing decision", &ProxyRoute{}, "https",
			http.Header{"X-Frame-Options": {"DENY"}},
			"max-age=31536000", nil, "nosniff"},
		{"the framing switch off adds no framing header", &ProxyRoute{FrameAncestorsOff: true}, "https", silentOrigin(),
			"max-age=31536000", nil, "nosniff"},
		{"the nosniff switch off adds no nosniff header", &ProxyRoute{NosniffOff: true}, "https", silentOrigin(),
			"max-age=31536000", []string{frameAncestorsValue}, ""},
		{"an application's own nosniff is kept", &ProxyRoute{}, "https",
			http.Header{"Content-Type": {"text/html"}, "X-Content-Type-Options": {"nosniff"}},
			"max-age=31536000", []string{frameAncestorsValue}, "nosniff"},
		{"an application's own HSTS is replaced over HTTPS", &ProxyRoute{}, "https",
			http.Header{"Strict-Transport-Security": {"max-age=0"}},
			"max-age=31536000", []string{frameAncestorsValue}, "nosniff"},
		{"an application's HSTS over HTTP passes as the application sent it", &ProxyRoute{}, "http",
			http.Header{"Strict-Transport-Security": {"max-age=60"}},
			"max-age=60", []string{frameAncestorsValue}, "nosniff"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := hookAnswer(t, tc.route, tc.scheme, http.StatusOK, tc.header)
			if h := got.Get("Strict-Transport-Security"); h != tc.wantHSTS {
				t.Errorf("Strict-Transport-Security %q, want %q", h, tc.wantHSTS)
			}
			if csp := got.Values("Content-Security-Policy"); strings.Join(csp, "|") != strings.Join(tc.wantCSP, "|") {
				t.Errorf("Content-Security-Policy %q, want %q", csp, tc.wantCSP)
			}
			if got.Get("X-Content-Type-Options") != tc.wantNosnif {
				t.Errorf("X-Content-Type-Options %q, want %q", got.Get("X-Content-Type-Options"), tc.wantNosnif)
			}
			if xfo, want := got.Values("X-Frame-Options"), tc.header.Values("X-Frame-Options"); strings.Join(xfo, "|") != strings.Join(want, "|") {
				t.Errorf("X-Frame-Options %q was changed from %q", xfo, want)
			}
		})
	}
}

// A switch answer is not a document: the framing and sniffing headers are not
// added to it. The proxy's HSTS is still set on the writer by the middleware.
func TestAWebSocketAnswerGetsNoFramingOrSniffingHeaders(t *testing.T) {
	in := httptest.NewRequest(http.MethodGet, "https://app.example.test/socket", nil)
	in.Header.Set("Connection", "Upgrade")
	in.Header.Set("Upgrade", "websocket")
	w := httptest.NewRecorder()
	hook := applicationResponseHook(w, in, "app.example.test", &ProxyRoute{}, "https")
	res := &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		Header:     http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}},
		Request:    in,
	}
	if err := hook(res); err != nil {
		t.Fatalf("the hook refused a WebSocket the client asked for: %v", err)
	}
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options"} {
		if _, ok := res.Header[h]; ok {
			t.Errorf("a 101 answer got %s", h)
		}
	}
}

// The writer's HSTS, set by the middleware for the proxy's own answers, is not
// sent twice when the application's answer is copied: the response's own copy
// is the one that goes out.
func TestTheWritersHSTSIsReplacedByTheApplicationsAnswer(t *testing.T) {
	in := httptest.NewRequest(http.MethodGet, "https://app.example.test/", nil)
	w := httptest.NewRecorder()
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	hook := applicationResponseHook(w, in, "app.example.test", &ProxyRoute{}, "http")
	res := &http.Response{StatusCode: http.StatusOK, Header: silentOrigin(), Request: in}
	if err := hook(res); err != nil {
		t.Fatal(err)
	}
	if _, ok := w.Header()["Strict-Transport-Security"]; ok {
		t.Error("the writer still holds the proxy's HSTS for an answer copied from the application")
	}
}

// The proxy's own answers on an application host carry HSTS when the request
// arrived over HTTPS, the connection's own or from a trusted edge that said so,
// and nothing otherwise.
func TestTheProxysOwnAnswersOnAnApplicationHostCarryHSTSOverHTTPS(t *testing.T) {
	configureTrustedEdge(t, "")
	svc := &Service{logger: zap.NewNop()}
	engine := svc.newApplicationChain(nil)
	cases := []struct {
		name    string
		url     string
		remote  string
		fwdHTTP string
		wantSTS bool
	}{
		{"the connection is HTTPS", "https://app.example.test/", "203.0.113.7:4444", "", true},
		{"a trusted edge declares https", "http://app.example.test/", "127.0.0.1:4444", "https", true},
		{"an untrusted peer declares https", "http://app.example.test/", "203.0.113.7:4444", "https", false},
		{"plain HTTP from a trusted edge", "http://app.example.test/", "127.0.0.1:4444", "http", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodTrace, tc.url, nil)
			req.RemoteAddr = tc.remote
			if tc.fwdHTTP != "" {
				req.Header.Set("X-Forwarded-Proto", tc.fwdHTTP)
			}
			w := httptest.NewRecorder()
			engine.ServeHTTP(w, req)
			if w.Code != http.StatusMethodNotAllowed {
				t.Fatalf("TRACE answered %d, want the refusal the proxy gives", w.Code)
			}
			got := w.Header().Get("Strict-Transport-Security")
			if tc.wantSTS && got != "max-age=31536000" {
				t.Errorf("Strict-Transport-Security %q, want max-age=31536000", got)
			}
			if !tc.wantSTS && got != "" {
				t.Errorf("Strict-Transport-Security %q on a plain answer, want none", got)
			}
		})
	}
}
