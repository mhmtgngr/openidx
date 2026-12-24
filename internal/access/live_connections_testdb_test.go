package access

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	goredis "github.com/redis/go-redis/v9"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/revocation"
)

// OPEN CONNECTIONS END WITHIN FIVE SECONDS OF A CUT.
//
// A WebSocket, an event stream and a download admitted once used to run until
// either side closed them: nothing looked at the session again. Each test below
// opens real connections through the built-in proxy, takes the access away and
// requires the client AND the application to see the connection end within
// cutDeadline, while a connection whose access was not taken away keeps flowing.

const cutDeadline = 5 * time.Second

// liveUpstream is an application with long-lived answers. Every request carries
// ?tag=, and ended(tag) is closed when the application sees that request end.
type liveUpstream struct {
	srv  *httptest.Server
	mu   sync.Mutex
	done map[string]chan struct{}
}

func (u *liveUpstream) ended(tag string) chan struct{} {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done[tag] == nil {
		u.done[tag] = make(chan struct{})
	}
	return u.done[tag]
}

func newLiveUpstream(t *testing.T) *liveUpstream {
	t.Helper()
	u := &liveUpstream{done: map[string]chan struct{}{}}
	stop := make(chan struct{})
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tag := r.URL.Query().Get("tag")
		if tag != "" {
			defer close(u.ended(tag))
		}
		tick := func(d time.Duration) bool {
			select {
			case <-r.Context().Done():
				return false
			case <-stop:
				return false
			case <-time.After(d):
				return true
			}
		}
		switch r.URL.Path {
		case "/ws": // echoes, and pings every 200 ms as a server keeping a socket open does
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer conn.Close()
			var wmu sync.Mutex
			gone := make(chan struct{})
			go func() {
				for {
					select {
					case <-gone:
						return
					case <-stop:
						conn.Close()
						return
					case <-time.After(200 * time.Millisecond):
					}
					wmu.Lock()
					_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second))
					wmu.Unlock()
				}
			}()
			defer close(gone)
			for {
				kind, msg, err := conn.ReadMessage()
				if err != nil {
					return
				}
				wmu.Lock()
				err = conn.WriteMessage(kind, msg)
				wmu.Unlock()
				if err != nil {
					return
				}
			}
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			for {
				if _, err := io.WriteString(w, "data: tick\n\n"); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				if !tick(100 * time.Millisecond) {
					return
				}
			}
		case "/download": // no Content-Length; ?chunks=0 never finishes
			total, _ := strconv.Atoi(r.URL.Query().Get("chunks"))
			pause, _ := time.ParseDuration(r.URL.Query().Get("pause"))
			chunk := []byte(strings.Repeat("x", 32<<10))
			for i := 0; total == 0 || i < total; i++ {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				if !tick(pause) {
					return
				}
			}
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-stop:
			}
		default:
			_, _ = io.WriteString(w, "upstream-ok")
		}
	}))
	t.Cleanup(func() { close(stop); u.srv.CloseClientConnections(); u.srv.Close() })
	return u
}

// liveProxy is the chain an application host is served by, over a real listener.
type liveProxy struct {
	t        *testing.T
	f        *adminGateFixture
	e        *adminGateEngine
	srv      *httptest.Server
	upstream *liveUpstream
}

func newLiveProxy(t *testing.T, f *adminGateFixture, e *adminGateEngine, u *liveUpstream) *liveProxy {
	t.Helper()
	srv := httptest.NewServer(e.svc.HostHandler(e.r, nil, gin.Recovery()))
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return &liveProxy{t: t, f: f, e: e, srv: srv, upstream: u}
}

func (p *liveProxy) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", p.srv.Listener.Addr().String())
}

// liveConnection is one open connection as its client sees it.
type liveConnection struct {
	t       *testing.T
	name    string
	mu      sync.Mutex
	n       int           // messages or reads received
	over    chan struct{} // closed when the client's side ends
	err     error
	ws      *websocket.Conn
	wsMu    sync.Mutex
	closing func()
	upDone  chan struct{}
}

func (c *liveConnection) received() int { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

func (c *liveConnection) got() { c.mu.Lock(); c.n++; c.mu.Unlock() }

func (c *liveConnection) end(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
	close(c.over)
}

func (p *liveProxy) newConnection(name, tag string) *liveConnection {
	return &liveConnection{t: p.t, name: name, over: make(chan struct{}), upDone: p.upstream.ended(tag)}
}

var liveTag struct {
	sync.Mutex
	n int
}

func nextTag() string {
	liveTag.Lock()
	defer liveTag.Unlock()
	liveTag.n++
	return fmt.Sprintf("t%d-%d", liveTag.n, time.Now().UnixNano())
}

// liveTestCookie is the session cookie's name here: the fixture's services run as
// production, where the cookie is host-bound whatever the transport.
var liveTestCookie = gatecookie.ProxySession(true)

// websocket opens a WebSocket. With chatty set the client sends a data frame
// four times a second; without it the client only answers the server's pings.
func (p *liveProxy) websocket(host, token string, chatty bool) *liveConnection {
	p.t.Helper()
	tag := nextTag()
	c := p.newConnection("websocket "+host, tag)
	d := &websocket.Dialer{NetDialContext: p.dial, HandshakeTimeout: cutDeadline}
	h := http.Header{}
	h.Set("Cookie", liveTestCookie+"="+token)
	ws, resp, err := d.Dial("ws://"+host+"/ws?tag="+tag, h)
	if err != nil {
		code := 0
		if resp != nil {
			code = resp.StatusCode
		}
		p.t.Fatalf("%s: dial: %v (status %d)", c.name, err, code)
	}
	p.t.Cleanup(func() { ws.Close() })
	c.ws = ws
	go func() {
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				c.end(err)
				return
			}
			c.got()
		}
	}()
	if chatty {
		go func() {
			for {
				select {
				case <-c.over:
					return
				case <-time.After(250 * time.Millisecond):
				}
				if err := c.send("hello"); err != nil {
					return
				}
			}
		}()
	}
	return c
}

func (c *liveConnection) send(msg string) error {
	c.wsMu.Lock()
	defer c.wsMu.Unlock()
	return c.ws.WriteMessage(websocket.TextMessage, []byte(msg))
}

func (p *liveProxy) request(host, token, pathAndQuery string) (*http.Response, error) {
	client := &http.Client{Transport: &http.Transport{DialContext: p.dial, DisableCompression: true}}
	req, _ := http.NewRequest(http.MethodGet, "http://"+host+pathAndQuery, nil)
	if token != "" {
		if strings.HasPrefix(token, "oidx_") {
			req.Header.Set("Authorization", "Bearer "+token)
		} else {
			req.AddCookie(&http.Cookie{Name: liveTestCookie, Value: token})
		}
	}
	return client.Do(req)
}

// signOut signs out as a browser does: a POST from a page of the host. It
// requires the sign-out to be accepted.
func (p *liveProxy) signOut(t *testing.T, host, token string) {
	t.Helper()
	client := &http.Client{
		Transport:     &http.Transport{DialContext: p.dial},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, _ := http.NewRequest(http.MethodPost, "http://"+host+"/access/.auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: liveTestCookie, Value: token})
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("sign out: %d %s", resp.StatusCode, b)
	}
}

// stream opens a long answer and reads it until it ends.
func (p *liveProxy) stream(host, token, path string) *liveConnection {
	p.t.Helper()
	tag := nextTag()
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	c := p.newConnection(path+" "+host, tag)
	resp, err := p.request(host, token, path+sep+"tag="+tag)
	if err != nil {
		p.t.Fatalf("%s: %v", c.name, err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		p.t.Fatalf("%s: %d %s", c.name, resp.StatusCode, b)
	}
	p.t.Cleanup(func() { resp.Body.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, err := resp.Body.Read(buf); err != nil {
				c.end(err)
				return
			}
			c.got()
		}
	}()
	return c
}

// flowing requires the connection to be open and to receive more.
func (c *liveConnection) flowing() {
	c.t.Helper()
	before := c.received()
	deadline := time.After(2 * time.Second)
	for c.received() == before {
		select {
		case <-c.over:
			c.t.Errorf("%s ended, and its access was not taken away: %v", c.name, c.err)
			return
		case <-deadline:
			c.t.Errorf("%s stopped receiving, and its access was not taken away", c.name)
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// cutBy requires both ends to see the connection end before deadline.
func (c *liveConnection) cutBy(deadline <-chan time.Time) {
	c.t.Helper()
	select {
	case <-c.over:
	case <-deadline:
		c.t.Errorf("%s: the client still had it %s after the cut", c.name, cutDeadline)
		return
	}
	// A truncated answer must not look like a whole one.
	if c.ws == nil && (c.err == nil || c.err == io.EOF) {
		c.t.Errorf("%s: the cut answer ended cleanly; the client would take it for complete", c.name)
	}
	select {
	case <-c.upDone:
	case <-deadline:
		c.t.Errorf("%s: the application still had it %s after the cut", c.name, cutDeadline)
	}
}

func expectCut(t *testing.T, conns ...*liveConnection) {
	t.Helper()
	deadline := make(chan time.Time)
	timer := time.AfterFunc(cutDeadline, func() { close(deadline) })
	defer timer.Stop()
	for _, c := range conns {
		c.cutBy(deadline)
	}
}

func (f *adminGateFixture) seedLiveUser(t *testing.T, name string) string {
	t.Helper()
	var id string
	if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1::uuid, $2, $3, true) RETURNING id::text`,
		f.orgA, name+"-"+f.suffix, name+"-"+f.suffix+"@example.test").Scan(&id); err != nil {
		t.Fatalf("seed user %s: %v", name, err)
	}
	return id
}

func (f *adminGateFixture) liveExec(t *testing.T, sql string, args ...interface{}) {
	t.Helper()
	if _, err := f.db.Pool.Exec(f.ctx, sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func (p *liveProxy) route(name string) (id, host string) {
	p.t.Helper()
	host = name + "-" + p.f.suffix + ".example.test"
	return p.f.seedProxyRoute(p.t, p.f.orgA, host, p.upstream.srv.URL), host
}

func (p *liveProxy) session(user, route string) liveProxySession {
	p.t.Helper()
	return p.f.seedMarkSession(p.t, p.e, markSession{org: p.f.orgA, user: user, route: route, started: time.Now().Add(-time.Minute), dated: true})
}

// A CUT USER'S OPEN CONNECTIONS END; A COLLEAGUE'S DO NOT.
func TestAKillSwitchEndsTheUsersOpenConnectionsAndNoOneElses(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	route, host := p.route("cut")
	target, bystander := p.session(f.userA, route), p.session(f.superA, route)

	open := func(token string) []*liveConnection {
		return []*liveConnection{
			p.websocket(host, token, true),
			p.stream(host, token, "/events"),
			p.stream(host, token, "/download?pause=50ms"),
		}
	}
	theirs, others := open(target.token), open(bystander.token)

	// A client that has stopped reading: the proxy is blocked writing to it.
	stalledTag := nextTag()
	stalled, err := p.request(host, target.token, "/download?tag="+stalledTag)
	if err != nil || stalled.StatusCode != http.StatusOK {
		t.Fatalf("the stalled download: %v", err)
	}
	defer stalled.Body.Close()

	// A request still waiting for the application.
	waiting := make(chan probeAnswer, 1)
	go func() {
		resp, err := p.request(host, target.token, "/slow")
		if err != nil {
			waiting <- probeAnswer{body: err.Error()}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		waiting <- probeAnswer{code: resp.StatusCode, body: string(b)}
	}()

	// A download that is not cut arrives whole.
	whole, err := p.request(host, bystander.token, "/download?chunks=140&pause=50ms")
	if err != nil {
		t.Fatalf("the bystander's download: %v", err)
	}
	defer whole.Body.Close()
	wholeDone := make(chan error, 1)
	var wholeBytes int64
	go func() {
		n, err := io.Copy(io.Discard, whole.Body)
		wholeBytes = n
		wholeDone <- err
	}()

	// Allowed: untouched connections stay open past two rechecks.
	time.Sleep(6500 * time.Millisecond)
	for _, c := range append(append([]*liveConnection{}, theirs...), others...) {
		c.flowing()
	}

	admin := f.userAdmin(p)
	if code, body := p.e.do(admin, http.MethodPost, "/api/v1/access/users/"+f.userA+"/kill-switch", `{"reason":"compromise suspected"}`); code != http.StatusOK {
		t.Fatalf("kill switch: %d %s", code, body)
	}
	expectCut(t, theirs...)
	select {
	case <-p.upstream.ended(stalledTag):
	case <-time.After(cutDeadline):
		t.Errorf("a download to a client that stopped reading was still running %s after the cut", cutDeadline)
	}
	select {
	case a := <-waiting:
		if a.code != http.StatusUnauthorized || !strings.Contains(a.body, "access revoked") {
			t.Errorf("the request still waiting for the application: %d %q, want 401 access revoked", a.code, a.body)
		}
	case <-time.After(cutDeadline):
		t.Errorf("the request waiting for the application was not answered after the cut")
	}

	// Allowed: the colleague's connections run on, and the download completes.
	for _, c := range others {
		c.flowing()
	}
	select {
	case err := <-wholeDone:
		if err != nil || wholeBytes != 140*32<<10 {
			t.Errorf("the bystander's download: %d bytes, %v; want %d", wholeBytes, err, 140*32<<10)
		}
	case <-time.After(20 * time.Second):
		t.Error("the bystander's download did not finish")
	}
}

func (f *adminGateFixture) userAdmin(p *liveProxy) string {
	return p.e.caller(f.adminA, f.orgA, "admin")
}

// EVERY WAY ACCESS ENDS CLOSES WHAT IS OPEN, THE MARK ALONE AMONG THEM.
func TestAnOpenConnectionEndsWhenItsAccessDoes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	admin := f.userAdmin(p)

	controlRoute, controlHost := p.route("kept")
	control := p.stream(controlHost, p.session(f.superA, controlRoute).token, "/events")
	openRoute, openHost := p.route("kept-anonymous")
	f.liveExec(t, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, openRoute)
	anonControl := p.stream(openHost, "", "/events")

	type live struct {
		user, route, host string
		s                 liveProxySession
	}
	signedIn := []struct {
		name string
		take func(t *testing.T, l live)
	}{
		{"mark-written-by-identity", func(t *testing.T, l live) { revokeAllFor(t, p.e, l.user) }},
		{"mark-written-through-the-revoker", func(t *testing.T, l live) {
			revocation.Revoker(p.e.svc.redis.RevocationDB(), nil)(context.Background(), l.user, "directory sync")
		}},
		{"account-disabled", func(t *testing.T, l live) {
			f.liveExec(t, `UPDATE users SET enabled = false WHERE id = $1::uuid`, l.user)
		}},
		{"session-revoked-by-an-admin", func(t *testing.T, l live) {
			if code, body := p.e.do(admin, http.MethodDelete, "/api/v1/access/sessions/"+l.s.id, ""); code >= 300 {
				t.Fatalf("revoke the session: %d %s", code, body)
			}
		}},
		{"session-row-revoked-only", func(t *testing.T, l live) {
			f.liveExec(t, `UPDATE proxy_sessions SET revoked = true WHERE id = $1::uuid`, l.s.id)
		}},
		{"signed-out", func(t *testing.T, l live) { p.signOut(t, l.host, l.s.token) }},
		{"route-disabled", func(t *testing.T, l live) {
			f.liveExec(t, `UPDATE proxy_routes SET enabled = false WHERE id = $1::uuid`, l.route)
		}},
		{"route-moved-to-another-host", func(t *testing.T, l live) {
			f.liveExec(t, `UPDATE proxy_routes SET from_url = $2 WHERE id = $1::uuid`, l.route, "https://moved-"+l.host)
		}},
		{"route-deleted", func(t *testing.T, l live) { f.liveExec(t, `DELETE FROM proxy_routes WHERE id = $1::uuid`, l.route) }},
	}
	for _, tc := range signedIn {
		t.Run(tc.name, func(t *testing.T) {
			c := *p
			c.t = t
			l := live{user: f.seedLiveUser(t, tc.name)}
			l.route, l.host = c.route(tc.name)
			l.s = c.session(l.user, l.route)
			ws, events := c.websocket(l.host, l.s.token, true), c.stream(l.host, l.s.token, "/events")
			ws.flowing()
			events.flowing()
			tc.take(t, l)
			expectCut(t, ws, events)
		})
	}

	t.Run("session-expired", func(t *testing.T) {
		c := *p
		c.t = t
		s := f.seedMarkSession(t, c.e, markSession{org: f.orgA, user: f.userA, route: controlRoute,
			started: time.Now().Add(-time.Minute), dated: true, expires: time.Now().Add(2 * time.Second)})
		events := c.stream(controlHost, s.token, "/events")
		events.flowing()
		time.Sleep(2 * time.Second)
		expectCut(t, events)
	})
	for _, tc := range []struct{ name, sql string }{
		{"anonymous-route-disabled", `UPDATE proxy_routes SET enabled = false WHERE id = $1::uuid`},
		{"anonymous-route-now-asks-for-sign-in", `UPDATE proxy_routes SET require_auth = true WHERE id = $1::uuid`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := *p
			c.t = t
			route, host := c.route(tc.name)
			f.liveExec(t, `UPDATE proxy_routes SET require_auth = false WHERE id = $1::uuid`, route)
			events := c.stream(host, "", "/events")
			events.flowing()
			f.liveExec(t, tc.sql, route)
			expectCut(t, events)
		})
	}

	// Allowed: nothing above touched these two.
	control.flowing()
	anonControl.flowing()
}

// hangingRead makes a read of a key under prefix outlast any check's budget.
type hangingRead struct {
	readFault
}

func (h *hangingRead) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if h.on.Load() && cmd.Name() == "get" {
			if args := cmd.Args(); len(args) > 1 && strings.HasPrefix(fmt.Sprint(args[1]), h.prefix) {
				time.Sleep(20 * time.Second)
			}
		}
		return next(ctx, cmd)
	}
}

// A CONNECTION WHOSE ACCESS CANNOT BE CHECKED IS CLOSED.
func TestAnOpenConnectionClosesWhenItsAccessCannotBeChecked(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	upstream := newLiveUpstream(t)
	for _, tc := range []struct {
		name string
		arm  func(split *splitRedis) func()
	}{
		{"mark-unreadable", func(s *splitRedis) func() {
			h := &readFault{prefix: revocation.UserTokensRevokedAtKey("")}
			s.revoke.AddHook(h)
			return func() { h.on.Store(true) }
		}},
		{"session-store-unreadable", func(s *splitRedis) func() {
			h := &readFault{prefix: "proxy_session:"}
			s.session.AddHook(h)
			return func() { h.on.Store(true) }
		}},
		{"session-store-hanging", func(s *splitRedis) func() {
			h := &hangingRead{readFault{prefix: "proxy_session:"}}
			s.session.AddHook(h)
			return func() { h.on.Store(true) }
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			split := newSplitRedis(t)
			fail := tc.arm(split)
			p := newLiveProxy(t, f, f.serveReplica(t, split.session, split.revoke), upstream)
			route, host := p.route(tc.name)
			s := p.session(f.userA, route)
			ws, events := p.websocket(host, s.token, true), p.stream(host, s.token, "/events")
			// Allowed: readable, the connections stay through a recheck.
			time.Sleep(3500 * time.Millisecond)
			ws.flowing()
			events.flowing()
			fail()
			expectCut(t, ws, events)
		})
	}
}

// ONLY WHAT THE PERSON SENDS KEEPS A WEBSOCKET FROM GOING IDLE.
func TestAnIdleWebSocketIsCutAndAnActiveOneStays(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	route, host := p.route("idle")
	f.liveExec(t, `UPDATE proxy_routes SET idle_timeout = 6 WHERE id = $1::uuid`, route)
	quietS, busyS := p.session(f.userA, route), p.session(f.superA, route)
	quiet, busy := p.websocket(host, quietS.token, false), p.websocket(host, busyS.token, true)

	// The session of a quiet socket that another request of the person keeps alive.
	otherRoute, otherHost := p.route("idle-elsewhere")
	f.liveExec(t, `UPDATE proxy_routes SET idle_timeout = 60 WHERE id = $1::uuid`, otherRoute)
	keptS := f.seedMarkSession(t, p.e, markSession{org: f.orgA, user: f.adminA, route: otherRoute,
		started: time.Now().Add(-time.Minute), dated: true, lastActive: time.Now().Add(-55 * time.Second)})
	kept := p.websocket(otherHost, keptS.token, false)
	// Opening the socket was itself a request; age the session again, then let
	// an ordinary request be its only activity.
	raw, err := p.e.svc.redis.Client.Get(context.Background(), "proxy_session:"+hashToken(keptS.token)).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	var blob map[string]interface{}
	if err := json.Unmarshal(raw, &blob); err != nil {
		t.Fatal(err)
	}
	blob["last_active"] = time.Now().Add(-55 * time.Second).Unix()
	raw, _ = json.Marshal(blob)
	if err := p.e.svc.redis.Client.Set(context.Background(), "proxy_session:"+hashToken(keptS.token), raw, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	resp, err := p.request(otherHost, keptS.token, "/page")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("the person's other request: %v", err)
	}
	resp.Body.Close()

	// Refused: the server's pings, and the client's answers to them, are not activity.
	select {
	case <-quiet.over:
	case <-time.After(6*time.Second + cutDeadline):
		t.Errorf("a WebSocket nobody sends on was still open past its idle timeout")
	}
	if f.blobStored(t, p.e, quietS) || !f.rowRevoked(t, quietS.id) {
		t.Errorf("the idle session was not ended: blob stored %v, row revoked %v", f.blobStored(t, p.e, quietS), f.rowRevoked(t, quietS.id))
	}
	// Allowed.
	time.Sleep(3 * time.Second)
	busy.flowing()
	// Looked at without sending on it, which would be activity of its own.
	select {
	case <-kept.over:
		t.Errorf("a quiet socket whose person is active elsewhere in the session was closed: %v", kept.err)
	default:
	}
}

// LOSING THE ASSIGNMENT ENDS THE CONNECTION UNDER ENFORCEMENT, NOT IN OBSERVE MODE.
func TestLosingTheAssignmentEndsAnOpenConnection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	upstream := newLiveUpstream(t)
	app := func(t *testing.T, route string, assigned ...string) string {
		t.Helper()
		var id string
		if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO applications (client_id, name, type, protocol, enabled, route_id, org_id)
			VALUES ($1, $1, 'proxy', 'proxy', true, $2::uuid, $3::uuid) RETURNING id::text`,
			"live-"+route, route, f.orgA).Scan(&id); err != nil {
			t.Fatalf("seed application: %v", err)
		}
		for _, u := range assigned {
			f.liveExec(t, `INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1::uuid, $2::uuid, $3::uuid)`, u, id, f.orgA)
		}
		return id
	}
	enforce := newLiveProxy(t, f, f.serveWith(t, f.db, &config.Config{Environment: "production", AccessAssignmentEnforce: true}), upstream)
	route, host := enforce.route("assigned")
	appID := app(t, route, f.userA, f.superA, f.operatorA)
	removed := enforce.stream(host, enforce.session(f.userA, route).token, "/events")
	expired := enforce.stream(host, enforce.session(f.operatorA, route).token, "/events")
	stays := enforce.stream(host, enforce.session(f.superA, route).token, "/events")

	observe := newLiveProxy(t, f, f.serve(t, f.db), upstream)
	seenRoute, seenHost := observe.route("observed")
	app(t, seenRoute)
	unassigned := observe.stream(seenHost, observe.session(f.userA, seenRoute).token, "/events")

	time.Sleep(3500 * time.Millisecond)
	removed.flowing()
	expired.flowing()
	f.liveExec(t, `DELETE FROM user_application_assignments WHERE user_id = $1::uuid AND application_id = $2::uuid`, f.userA, appID)
	f.liveExec(t, `UPDATE user_application_assignments SET expires_at = NOW() - INTERVAL '1 second' WHERE user_id = $1::uuid AND application_id = $2::uuid`, f.operatorA, appID)
	expectCut(t, removed, expired)
	stays.flowing()
	unassigned.flowing()
}

// A MACHINE'S STREAM ENDS WHEN ITS KEY OR ITS ADMISSION DOES.
func TestAServiceTokensStreamEndsWithItsKey(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	route, host := p.route("export")
	account := func(name string) string {
		var id string
		if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO service_accounts (name, org_id, status) VALUES ($1, $2::uuid, 'active') RETURNING id::text`,
			name+"-"+f.suffix, f.orgA).Scan(&id); err != nil {
			t.Fatalf("seed service account: %v", err)
		}
		f.liveExec(t, `INSERT INTO proxy_route_service_accounts (route_id, service_account_id, org_id) VALUES ($1::uuid, $2::uuid, $3::uuid)`, route, id, f.orgA)
		return id
	}
	key := func(account string) (raw, hash string) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		raw = "oidx_" + hex.EncodeToString(b)
		sum := sha256.Sum256([]byte(raw))
		hash = hex.EncodeToString(sum[:])
		f.liveExec(t, `INSERT INTO api_keys (name, key_prefix, key_hash, service_account_id, scopes, status, org_id)
			VALUES ('k', $1, $2, $3::uuid, '{}', 'active', $4::uuid)`, raw[:12], hash, account, f.orgA)
		return raw, hash
	}
	revokedKey, revokedHash := key(account("revoked"))
	removed := account("removed")
	removedKey, _ := key(removed)
	keptKey, _ := key(account("kept"))
	a, b, kept := p.stream(host, revokedKey, "/events"), p.stream(host, removedKey, "/events"), p.stream(host, keptKey, "/events")
	time.Sleep(3500 * time.Millisecond)
	a.flowing()
	b.flowing()
	f.liveExec(t, `UPDATE api_keys SET status = 'revoked' WHERE key_hash = $1`, revokedHash)
	f.liveExec(t, `DELETE FROM proxy_route_service_accounts WHERE route_id = $1::uuid AND service_account_id = $2::uuid`, route, removed)
	expectCut(t, a, b)
	kept.flowing()
}

// A CUT WRITES NO CREDENTIAL TO THE LOG. ReverseProxy aborts a cut answer by
// panicking, and gin.Recovery would dump the request's headers on recovering,
// masking Authorization alone. The abort is held below the recovery
// (application_chain.go), so the recovery writes nothing at all.
func TestACutDoesNotLogTheRequestsCredentials(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	var logged bytes.Buffer
	before := gin.DefaultErrorWriter
	gin.DefaultErrorWriter = &logged // read by gin.Recovery when the chain is built
	t.Cleanup(func() { gin.DefaultErrorWriter = before })
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	route, host := p.route("logged")
	session := p.session(f.userA, route)

	const apiKey = "application-key-not-for-logs"
	req, _ := http.NewRequest(http.MethodGet, "http://"+host+"/events", nil)
	req.AddCookie(&http.Cookie{Name: liveTestCookie, Value: session.token})
	req.Header.Set("X-Api-Key", apiKey)
	client := &http.Client{Transport: &http.Transport{DialContext: p.dial}}
	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("open the stream: %v", err)
	}
	defer resp.Body.Close()

	f.liveExec(t, `UPDATE proxy_routes SET enabled = false WHERE id = $1::uuid`, route)
	over := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(over) }()
	select {
	case <-over:
	case <-time.After(cutDeadline):
		t.Fatalf("the stream was still open %s after the route was disabled", cutDeadline)
	}
	p.srv.Close() // the handler has returned, so its recovery has logged

	out := logged.String()
	if out != "" {
		t.Errorf("the recovery was reached by a cut answer:\n%s", out)
	}
	for _, secret := range []string{session.token, apiKey} {
		if strings.Contains(out, secret) {
			t.Errorf("the log holds a credential of the cut request:\n%s", out)
		}
	}
}
