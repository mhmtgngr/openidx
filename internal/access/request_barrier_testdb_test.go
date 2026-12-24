package access

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	dto "github.com/prometheus/client_model/go"
)

// barrierUpstream is the design's trial application: it reflects the asking
// origin into Access-Control-Allow-Origin, allows framing, speaks WebSocket,
// and counts what reaches it.
type barrierUpstream struct {
	srv  *httptest.Server
	seen atomic.Int64
}

func newBarrierUpstream(t *testing.T) *barrierUpstream {
	t.Helper()
	u := &barrierUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.seen.Add(1)
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		if websocket.IsWebSocketUpgrade(r) {
			conn, err := (&websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}).Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			_ = conn.WriteMessage(websocket.TextMessage, []byte("hello"))
			return
		}
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func barrierCount(t *testing.T, mode, reason string) float64 {
	t.Helper()
	var m dto.Metric
	if err := requestBarrierTotal.WithLabelValues(mode, reason).Write(&m); err != nil {
		t.Fatalf("read the counter: %v", err)
	}
	return m.GetCounter().GetValue()
}

const namedOrigin = "https://partner.example.test"

type barrierFlow struct {
	p             *proxyFlow
	host, sibling string
	route, ck     string
	up            *barrierUpstream
}

func newBarrierFlow(t *testing.T, mode string) barrierFlow {
	t.Helper()
	p := newProxyFlow(t)
	p.svc.config.AccessRequestBarrier = mode
	b := barrierFlow{p: p, host: p.routeHost("trial"), up: newBarrierUpstream(t)}
	b.sibling = "https://" + p.routeHost("evil")
	b.route = p.f.seedProxyRoute(t, p.f.orgA, b.host, b.up.srv.URL)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET cors_allowed_origins = $2::jsonb WHERE id = $1::uuid`,
		b.route, `["`+namedOrigin+`"]`); err != nil {
		t.Fatalf("name an origin on the route: %v", err)
	}
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, b.host, "/")
	b.ck = signedIn(session)
	return b
}

type barrierRequest struct {
	name, method, path string
	header             []string
}

// barrierRefusal reports whether body is the barrier's refusal: the JSON naming
// message, or the page a navigation gets (refusal_page.go).
func barrierRefusal(body, message string) bool {
	return strings.Contains(body, message) || strings.Contains(body, "This request came from another site")
}

// ordinary are the requests that must work in either mode.
func (b barrierFlow) ordinary() []barrierRequest {
	own := "https://" + b.host
	return []barrierRequest{
		{"the application's own fetch", "GET", "/data", []string{"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty"}},
		{"the application's own POST", "POST", "/save", []string{"Sec-Fetch-Site", "same-origin", "Origin", own}},
		{"a typed address", "GET", "/", []string{"Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}},
		{"the return from the identity provider", "GET", "/", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}},
		{"a POST from the named origin", "POST", "/hook", []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Origin", namedOrigin}},
		{"a POST without Sec-Fetch from the own origin", "POST", "/save", []string{"Origin", own}},
		{"a POST without Sec-Fetch from the named origin", "POST", "/hook", []string{"Origin", namedOrigin}},
	}
}

// foreign are a sibling page's requests that only the barrier stops: none of
// them is a write the older origin check looks at.
func (b barrierFlow) foreign() []barrierRequest {
	return []barrierRequest{
		{"a fetch GET", "GET", "/data", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Origin", b.sibling}},
		{"an embedded frame", "GET", "/", []string{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "iframe"}},
	}
}

func (b barrierFlow) formPost() barrierRequest {
	return barrierRequest{"a form POST", "POST", "/transfer", []string{
		"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document",
		"Origin", b.sibling, "Content-Type", "application/x-www-form-urlencoded"}}
}

func (b barrierFlow) do(t *testing.T, r barrierRequest) (status int, body string, reached int64) {
	t.Helper()
	before := b.up.seen.Load()
	resp, body := b.p.send(t, r.method, b.host, r.path, cookieHeader(b.ck, r.header...), "a=1")
	return resp.StatusCode, body, b.up.seen.Load() - before
}

// upgrade opens a WebSocket through the proxy and reports the handshake's
// status, having read the application's greeting when it succeeded.
func (b barrierFlow) upgrade(t *testing.T, origin, site string) (status int, reached int64) {
	t.Helper()
	before := b.up.seen.Load()
	h := http.Header{"Host": {b.host}, "Cookie": {b.ck}}
	if origin != "" {
		h.Set("Origin", origin)
	}
	if site != "" {
		h.Set("Sec-Fetch-Site", site)
		h.Set("Sec-Fetch-Mode", "websocket")
	}
	d := &websocket.Dialer{HandshakeTimeout: 10 * time.Second}
	conn, resp, err := d.Dial("ws"+strings.TrimPrefix(b.p.srv.URL, "http")+"/socket", h)
	if resp != nil {
		status = resp.StatusCode
	}
	if err == nil {
		defer conn.Close()
		if _, msg, err := conn.ReadMessage(); err != nil || string(msg) != "hello" {
			t.Errorf("the socket from %q: %q %v", origin, msg, err)
		}
	} else if resp == nil {
		t.Fatalf("dial: %v", err)
	}
	return status, b.up.seen.Load() - before
}

func (b barrierFlow) records(t *testing.T, eventType string) int {
	t.Helper()
	var n int
	if err := b.p.f.db.Pool.QueryRow(b.p.f.ctx, `
		SELECT count(*) FROM unified_audit_events
		WHERE route_id = $1 AND event_type = $2 AND org_id = $3::uuid
		  AND details->>'reason' IS NOT NULL`, b.route, eventType, b.p.f.orgA).Scan(&n); err != nil {
		t.Fatalf("count the records: %v", err)
	}
	return n
}

func TestTheBarrierRefusesAnotherSitesRequestsWhenEnforcing(t *testing.T) {
	b := newBarrierFlow(t, "enforce")
	for _, r := range b.ordinary() {
		if code, body, got := b.do(t, r); code != http.StatusOK || body != "upstream-ok" || got != 1 {
			t.Errorf("%s: %d %q, %d reached the application; want 200 and 1", r.name, code, body, got)
		}
	}
	for _, origin := range []string{"https://" + b.host, namedOrigin} {
		if code, got := b.upgrade(t, origin, ""); code != http.StatusSwitchingProtocols || got != 1 {
			t.Errorf("a socket from %s: %d, %d reached; want 101 and 1", origin, code, got)
		}
	}
	if n := b.records(t, "proxy_access_denied"); n != 0 {
		t.Errorf("legitimate requests were recorded as refused %d times", n)
	}

	refused := barrierCount(t, "enforce", "same_site")
	foreign := append(b.foreign(), b.formPost())
	for _, r := range foreign {
		code, body, got := b.do(t, r)
		if code != http.StatusForbidden || !barrierRefusal(body, "cross-application request blocked") || got != 0 {
			t.Errorf("%s from a sibling: %d %q, %d reached; want 403 and 0", r.name, code, body, got)
		}
	}
	for _, site := range []string{"same-site", ""} {
		if code, got := b.upgrade(t, b.sibling, site); code != http.StatusForbidden || got != 0 {
			t.Errorf("a socket from a sibling (Sec-Fetch-Site %q): %d, %d reached; want 403 and 0", site, code, got)
		}
	}
	if n, want := b.records(t, "proxy_access_denied"), len(foreign)+2; n != want {
		t.Errorf("%d refusals recorded, want %d", n, want)
	}
	if got := barrierCount(t, "enforce", "same_site") - refused; got != 4 {
		t.Errorf("same_site counter rose by %v, want 4", got)
	}
	// A refused request leaves the session as it was.
	if code, body, _ := b.do(t, b.ordinary()[0]); code != http.StatusOK {
		t.Errorf("the session after the refusals: %d %q", code, body)
	}

	// CSRF_TRUSTED_DOMAIN admits nobody the route does not name.
	b.p.svc.config.CSRFTrustedDomain = "example.test"
	if code, _, got := b.do(t, b.formPost()); code != http.StatusForbidden || got != 0 {
		t.Errorf("a form POST from a host under the trusted domain: %d, %d reached; want 403 and 0", code, got)
	}
}

// In observe mode nothing the barrier alone would stop is stopped, each such
// request is recorded, and the write the origin check already refused is still
// refused.
func TestTheBarrierOnlyRecordsWhenObserving(t *testing.T) {
	// The unset value is observe.
	b := newBarrierFlow(t, "")
	for _, r := range b.ordinary() {
		if code, body, got := b.do(t, r); code != http.StatusOK || got != 1 {
			t.Errorf("%s: %d %q, %d reached; want 200 and 1", r.name, code, body, got)
		}
	}
	if n := b.records(t, "proxy_request_barrier_would_block"); n != 0 {
		t.Errorf("legitimate requests were recorded %d times", n)
	}

	for _, r := range b.foreign() {
		if code, body, got := b.do(t, r); code != http.StatusOK || got != 1 {
			t.Errorf("%s: %d %q, %d reached; observe stops nothing new", r.name, code, body, got)
		}
	}
	if code, got := b.upgrade(t, b.sibling, "same-site"); code != http.StatusSwitchingProtocols || got != 1 {
		t.Errorf("a sibling's socket: %d, %d reached; observe stops nothing new", code, got)
	}
	if n := b.records(t, "proxy_request_barrier_would_block"); n != 3 {
		t.Errorf("%d would-be refusals recorded, want 3", n)
	}

	code, body, got := b.do(t, b.formPost())
	if code != http.StatusForbidden || !barrierRefusal(body, "cross-origin request blocked") || got != 0 {
		t.Errorf("a sibling's form POST: %d %q, %d reached; the origin check's refusal stays", code, body, got)
	}
	if n := b.records(t, "proxy_access_denied"); n != 1 {
		t.Errorf("%d refusals recorded, want 1", n)
	}

	// A host under the trusted domain writes today, so observe lets it through
	// and records that enforcing would not.
	b.p.svc.config.CSRFTrustedDomain = "example.test"
	if code, _, got := b.do(t, b.formPost()); code != http.StatusOK || got != 1 {
		t.Errorf("a trusted-domain POST in observe: %d, %d reached; want 200 and 1", code, got)
	}
	if n := b.records(t, "proxy_request_barrier_would_block"); n != 4 {
		t.Errorf("%d would-be refusals recorded, want 4", n)
	}

	// With CSRF_ENABLED=false nothing was refused before, and observe refuses
	// nothing.
	b.p.svc.config.CSRFTrustedDomain = ""
	b.p.svc.config.CSRFEnabled = false
	if code, _, got := b.do(t, b.formPost()); code != http.StatusOK || got != 1 {
		t.Errorf("CSRF off: %d, %d reached; want 200 and 1", code, got)
	}
}

// Only a request that carries the session cookie is judged, on a route that
// needs no sign-in too, and forward-auth is not judged at all.
func TestTheBarrierJudgesOnlyRequestsWithTheSessionCookie(t *testing.T) {
	b := newBarrierFlow(t, "enforce")
	evil := b.foreign()[0]

	resp, body := b.p.send(t, evil.method, b.host, evil.path, cookieHeader("theme=dark", evil.header...), "")
	if resp.StatusCode == http.StatusForbidden {
		t.Errorf("without the cookie: %d %q; want the sign-in answer", resp.StatusCode, body)
	}

	if _, err := b.p.f.db.Pool.Exec(b.p.f.ctx, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, b.route); err != nil {
		t.Fatalf("open the route: %v", err)
	}
	if code, _, got := b.do(t, evil); code != http.StatusForbidden || got != 0 {
		t.Errorf("with the cookie on an open route: %d, %d reached; want 403 and 0", code, got)
	}
	before := b.up.seen.Load()
	resp, body = b.p.send(t, evil.method, b.host, evil.path, cookieHeader("theme=dark", evil.header...), "")
	if resp.StatusCode != http.StatusOK || b.up.seen.Load()-before != 1 {
		t.Errorf("without the cookie on an open route: %d %q; want 200", resp.StatusCode, body)
	}

	// Forward-auth, asked at the access service's own host, is not judged.
	h := cookieHeader(b.ck, evil.header...)
	h.Set("X-Forwarded-Host", b.host)
	h.Set("X-Forwarded-Uri", "/data")
	h.Set("Authorization", "Bearer "+b.p.issuer.bearer(t, b.p.f.userA, b.p.f.orgA, "staff"))
	resp, body = b.p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide", h, "")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("forward-auth with a sibling's headers: %d %q; want 200", resp.StatusCode, body)
	}
}

// The proxy's own paths on an application's host are judged by the same rule,
// before the session is read.
func TestTheBarrierCoversTheReservedPaths(t *testing.T) {
	b := newBarrierFlow(t, "enforce")
	const session = "/access/.auth/session"
	for _, header := range [][]string{
		{"Sec-Fetch-Site", "same-origin"},
		{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"},
	} {
		resp, body := b.p.send(t, http.MethodGet, b.host, session, cookieHeader(b.ck, header...), "")
		if resp.StatusCode != http.StatusOK {
			t.Errorf("the session with %v: %d %q; want 200", header, resp.StatusCode, body)
		}
	}
	resp, body := b.p.send(t, http.MethodGet, b.host, session, cookieHeader(b.ck, b.foreign()[0].header...), "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "cross-application request blocked") {
		t.Errorf("a sibling's read of the session: %d %q; want 403", resp.StatusCode, body)
	}
	if n := b.records(t, "proxy_access_denied"); n != 1 {
		t.Errorf("%d refusals recorded, want 1", n)
	}

	b.p.svc.config.AccessRequestBarrier = "observe"
	resp, body = b.p.send(t, http.MethodGet, b.host, session, cookieHeader(b.ck, b.foreign()[0].header...), "")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("observe: %d %q; want 200", resp.StatusCode, body)
	}
}
