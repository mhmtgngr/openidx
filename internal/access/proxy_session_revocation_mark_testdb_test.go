package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/revocation"
)

// THE PROXY READS THE USER'S REVOCATION MARK ON EVERY COOKIE REQUEST.
//
// A proxy session used to be ended only by deleting its blob, so a user whose
// access was cut by any path other than the one that deletes it -- the kill
// switch, a disable, a role removed, sign-out everywhere -- kept every application
// session they held until the blob expired, twelve hours after sign-in. Each
// session now records the date its token dates from, and the cookie path refuses
// a session the user's revoke-all marker reaches: 401 and the cookie cleared, the
// row marked revoked. A session whose mark cannot be read is answered 503 and is
// not forwarded. The tests below drive the real route table over a real listener.

// splitRedis is the session store and the revocation store as two Redis
// instances, so a test can fail one without the other, as an install with
// REDIS_REVOCATION_URL can.
type splitRedis struct {
	session, revoke       *goredis.Client
	sessionSrv, revokeSrv *miniredis.Miniredis
}

func newSplitRedis(t *testing.T) *splitRedis {
	t.Helper()
	s := &splitRedis{sessionSrv: miniredis.RunT(t), revokeSrv: miniredis.RunT(t)}
	s.session = goredis.NewClient(&goredis.Options{Addr: s.sessionSrv.Addr()})
	s.revoke = goredis.NewClient(&goredis.Options{Addr: s.revokeSrv.Addr()})
	t.Cleanup(func() { _ = s.session.Close(); _ = s.revoke.Close() })
	return s
}

// serveReplica is one access service over the given stores, with the routes
// and the stand-in caller serveWith sets up. Two of them over one database and
// one pair of Redis instances are two replicas.
func (f *adminGateFixture) serveReplica(t *testing.T, session, revoke *goredis.Client) *adminGateEngine {
	t.Helper()
	cfg := &config.Config{Environment: "production"}
	svc := NewService(f.db, &database.RedisClient{Client: session, Revocation: revoke}, cfg, zap.NewNop())
	svc.SetAuditService(NewUnifiedAuditService(f.db, zap.NewNop()))
	e := &adminGateEngine{r: gin.New(), svc: svc, callers: map[string]adminGateCaller{}}
	RegisterRoutes(e.r, svc, func(c *gin.Context) {
		cl := e.callers[c.GetHeader("X-Test-Caller")]
		c.Set("user_id", cl.user)
		c.Set("org_id", cl.org)
		c.Set("roles", cl.roles)
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: cl.org}))
		c.Next()
	})
	return e
}

// readFault makes every read of a key under prefix fail, as a Redis that cannot
// answer does. Writes, and reads of other keys, pass.
type readFault struct {
	prefix string
	on     atomic.Bool
}

func (h *readFault) DialHook(next goredis.DialHook) goredis.DialHook { return next }

func (h *readFault) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return next
}

func (h *readFault) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if h.on.Load() && cmd.Name() == "get" {
			if args := cmd.Args(); len(args) > 1 && strings.HasPrefix(fmt.Sprint(args[1]), h.prefix) {
				err := errors.New("injected: redis cannot answer the read")
				cmd.SetErr(err)
				return err
			}
		}
		return next(ctx, cmd)
	}
}

// markProbe sends the requests a browser or the edge sends to a proxied
// application, over a real listener. decider is the caller forward-auth is
// asked as.
type markProbe struct {
	t       *testing.T
	srv     *httptest.Server
	client  *http.Client
	decider string
}

// probeAnswer is one response the probe got.
type probeAnswer struct {
	code   int
	header http.Header
	body   string
}

func newMarkProbe(t *testing.T, e *adminGateEngine, user, org string) *markProbe {
	t.Helper()
	srv := httptest.NewServer(e.r)
	t.Cleanup(srv.Close)
	return &markProbe{
		t:       t,
		srv:     srv,
		client:  &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		decider: e.caller(user, org),
	}
}

func (p *markProbe) send(req *http.Request, token string, asCaller bool) probeAnswer {
	p.t.Helper()
	if token != "" {
		req.AddCookie(&http.Cookie{Name: hostSessionName, Value: token})
	}
	if asCaller {
		req.Header.Set("X-Test-Caller", p.decider)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		p.t.Fatalf("%s %s: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return probeAnswer{code: resp.StatusCode, header: resp.Header, body: string(body)}
}

// proxy is the data plane: the catch-all route, found by the Host header.
func (p *markProbe) proxy(host, token string) probeAnswer {
	p.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, p.srv.URL+"/payslips", nil)
	asBrowser(req)
	req.Host = host
	return p.send(req, token, false)
}

// decide is forward-auth, as APISIX asks it about a request to host.
func (p *markProbe) decide(host, token string) probeAnswer {
	p.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, p.srv.URL+"/api/v1/access/auth/decide", nil)
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Uri", "/payslips")
	return p.send(req, token, true)
}

// session is GET /access/.auth/session as the browser addressing host.
func (p *markProbe) session(host, token string) probeAnswer {
	p.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, p.srv.URL+"/access/.auth/session", nil)
	req.Host = host
	return p.send(req, token, false)
}

// justify is GET /access/.auth/justify as the browser addressing host.
func (p *markProbe) justify(host, token string) probeAnswer {
	p.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, p.srv.URL+"/access/.auth/justify", nil)
	req.Host = host
	return p.send(req, token, false)
}

// clearsProxyCookie reports whether a response removes the proxy session cookie.
func clearsProxyCookie(h http.Header) bool {
	for _, v := range h.Values("Set-Cookie") {
		if strings.HasPrefix(v, hostSessionName+"=;") && strings.Contains(v, "Max-Age=0") {
			return true
		}
	}
	return false
}

// setsProxyCookie reports whether a response sets or removes the proxy session cookie.
func setsProxyCookie(h http.Header) bool {
	for _, v := range h.Values("Set-Cookie") {
		if strings.HasPrefix(v, hostSessionName+"=") {
			return true
		}
	}
	return false
}

// refusedToSignIn reports whether an answer sends the browser to sign in.
func refusedToSignIn(a probeAnswer) bool {
	return a.code == http.StatusFound && strings.HasPrefix(a.header.Get("Location"), "/access/.auth/login")
}

// markSession is a proxy session as createSession leaves it. A dated one comes
// from a token that carried its issue time and grant time: the blob holds both,
// and the row the time it started. An undated one, as every session an earlier
// release wrote, holds neither.
type markSession struct {
	org, user, route string
	started          time.Time // the row's started_at; a dated blob's date. Zero is now.
	dated            bool
	expires          time.Time // the blob's expiry. Zero is an hour from now.
	lastActive       time.Time // the blob's last activity. Zero is now.
}

func (f *adminGateFixture) seedMarkSession(t *testing.T, e *adminGateEngine, m markSession) liveProxySession {
	t.Helper()
	token := fmt.Sprintf("mark-%s-%s-%d", m.user, m.route, time.Now().UnixNano())
	if m.started.IsZero() {
		m.started = time.Now()
	}
	m.started = m.started.Truncate(time.Microsecond)
	if m.expires.IsZero() {
		m.expires = time.Now().Add(time.Hour)
	}
	if m.lastActive.IsZero() {
		m.lastActive = time.Now()
	}
	var id, fromURL string
	if err := f.db.Pool.QueryRow(f.ctx, `
		INSERT INTO proxy_sessions (org_id, user_id, route_id, session_token, ip_address, user_agent, started_at, expires_at)
		VALUES ($1::uuid, $2::uuid, $3::uuid, $4, '203.0.113.9', 'test', $5, NOW() + INTERVAL '1 hour')
		RETURNING id::text, (SELECT from_url FROM proxy_routes WHERE id = $3::uuid)`,
		m.org, m.user, m.route, hashToken(token), m.started).Scan(&id, &fromURL); err != nil {
		t.Fatalf("seed proxy session: %v", err)
	}
	routeURL, err := url.Parse(fromURL)
	if err != nil {
		t.Fatalf("route %s from_url %q: %v", m.route, fromURL, err)
	}
	blob := map[string]interface{}{
		"id":          id,
		"user_id":     m.user,
		"email":       m.user + "@example.test",
		"name":        "Someone",
		"roles":       []string{},
		"host":        sessionHost(routeURL.Host),
		"org_id":      m.org,
		"expires":     m.expires.Unix(),
		"last_active": m.lastActive.Unix(),
	}
	if m.dated {
		blob["iat"] = m.started.Unix()
		blob["granted_at_us"] = m.started.UnixMicro()
	}
	raw, err := json.Marshal(blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.redis.Client.Set(context.Background(), "proxy_session:"+hashToken(token), raw, time.Hour).Err(); err != nil {
		t.Fatalf("seed the session blob: %v", err)
	}
	return liveProxySession{id: id, token: token}
}

// blobStored reports whether the session's blob is still in the session store.
func (f *adminGateFixture) blobStored(t *testing.T, e *adminGateEngine, s liveProxySession) bool {
	t.Helper()
	n, err := e.svc.redis.Client.Exists(context.Background(), "proxy_session:"+hashToken(s.token)).Result()
	if err != nil {
		t.Fatalf("read the session store: %v", err)
	}
	return n > 0
}

func (f *adminGateFixture) rowRevoked(t *testing.T, id string) bool {
	t.Helper()
	var r bool
	if err := f.db.Pool.QueryRow(f.ctx, `SELECT COALESCE(revoked, false) FROM proxy_sessions WHERE id = $1::uuid`, id).Scan(&r); err != nil {
		t.Fatalf("read session %s: %v", id, err)
	}
	return r
}

// revokeAllFor writes the revoke-all marker the way identity's disable does.
func revokeAllFor(t *testing.T, e *adminGateEngine, user string) {
	t.Helper()
	if err := revocation.RevokeUserTokens(context.Background(), e.svc.redis.RevocationDB(), user); err != nil {
		t.Fatalf("write the revocation marker: %v", err)
	}
}

// A SESSION DATED BEFORE THE USER'S MARK IS CUT, ON EVERY ENFORCEMENT POINT.
func TestAProxySessionEndsAtTheUsersRevocationMark(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	probe := newMarkProbe(t, e, f.adminA, f.orgA)
	upstream := newRecordingUpstream(t)
	host := "mark-" + f.suffix + ".example.test"
	journalHost := "mark-justify-" + f.suffix + ".example.test"
	route := f.seedProxyRoute(t, f.orgA, host, upstream.srv.URL)
	justifyRoute := f.seedProxyRoute(t, f.orgA, journalHost, upstream.srv.URL)
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE proxy_routes SET require_justification = true WHERE id = $1::uuid`, justifyRoute); err != nil {
		t.Fatalf("require justification on a route: %v", err)
	}

	before := time.Now().Add(-time.Minute)
	target := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, started: before, dated: true})
	bystander := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.adminA, route: route, started: before, dated: true})
	noMark := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.superA, route: route})

	// Allowed before any mark: every session reaches the application.
	for _, s := range []struct {
		name  string
		token string
	}{{"the target", target.token}, {"a colleague's", bystander.token}, {"an undated one for a user with no mark", noMark.token}} {
		if a := probe.proxy(host, s.token); a.code != http.StatusOK || a.body != "upstream-ok" {
			t.Fatalf("before the mark, %s session at the proxy: %d %q", s.name, a.code, a.body)
		}
	}

	revokeAllFor(t, e, f.userA)
	time.Sleep(2 * time.Millisecond)
	// A sign-in after the mark dates after it, and is not cut.
	fresh := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, dated: true})

	// Allowed after the mark: the user's fresh session, another user's session
	// dated before this mark, and an undated session of a user with no mark.
	for _, s := range []struct {
		name  string
		token string
	}{{"the user's fresh sign-in", fresh.token}, {"a colleague's", bystander.token}, {"an undated one for a user with no mark", noMark.token}} {
		if a := probe.proxy(host, s.token); a.code != http.StatusOK {
			t.Errorf("after the mark, %s session at the proxy: %d %q, want 200", s.name, a.code, a.body)
		}
		if a := probe.decide(host, s.token); a.code != http.StatusOK {
			t.Errorf("after the mark, %s session at forward-auth: %d %q, want 200", s.name, a.code, a.body)
		}
	}
	if a := probe.decide(host, fresh.token); a.code != http.StatusOK {
		t.Errorf("the fresh sign-in at forward-auth: %d, want 200", a.code)
	}

	// Refused: each enforcement point answers a cut session 401 and removes it.
	seen := upstream.count()
	cut := func(name string, a probeAnswer, s liveProxySession) {
		t.Helper()
		// The proxy answers a browser loading a page with the refusal page
		// (refusal_page.go) and everything else with the JSON.
		if a.code != http.StatusUnauthorized || (!strings.Contains(a.body, "access revoked") && !strings.Contains(a.body, "Your access has ended")) {
			t.Errorf("%s: %d %q, want 401 access revoked", name, a.code, a.body)
		}
		if !clearsProxyCookie(a.header) {
			t.Errorf("%s: the answer does not clear the session cookie", name)
		}
		if f.blobStored(t, e, s) {
			t.Errorf("%s: the session's blob is still stored", name)
		}
		if !f.rowRevoked(t, s.id) {
			t.Errorf("%s: the session's row does not read revoked", name)
		}
	}
	atProxy := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, started: before, dated: true})
	cut("the proxy", probe.proxy(host, atProxy.token), atProxy)
	if a := probe.proxy(host, atProxy.token); a.code != http.StatusUnauthorized {
		t.Errorf("the cut session on its next request at the proxy: %d, want 401", a.code)
	}
	atDecide := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, started: before, dated: true})
	cut("forward-auth", probe.decide(host, atDecide.token), atDecide)
	atSession := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, started: before, dated: true})
	cut("/access/.auth/session", probe.session(host, atSession.token), atSession)
	atJustify := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: justifyRoute, started: before, dated: true})
	cut("/access/.auth/justify", probe.justify(journalHost, atJustify.token), atJustify)
	// A session with no date at all is older than every mark.
	undated := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route})
	cut("an undated session under a mark", probe.proxy(host, undated.token), undated)

	if upstream.count() != seen {
		t.Errorf("a cut session reached the application: %d requests, want %d", upstream.count(), seen)
	}
	// The mark did not cut the user's own fresh sign-in, nor anyone else's.
	if a := probe.proxy(host, fresh.token); a.code != http.StatusOK {
		t.Errorf("the fresh sign-in after the refusals: %d, want 200", a.code)
	}
}

// A SESSION WHOSE MARK CANNOT BE READ IS REFUSED, NOT FORWARDED AND NOT DROPPED.
func TestAProxySessionIsRefusedWhenTheRevocationMarkCannotBeRead(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	split := newSplitRedis(t)
	markFault := &readFault{prefix: revocation.UserTokensRevokedAtKey("")}
	split.revoke.AddHook(markFault)
	blobFault := &readFault{prefix: "proxy_session:"}
	split.session.AddHook(blobFault)
	e := f.serveReplica(t, split.session, split.revoke)
	probe := newMarkProbe(t, e, f.adminA, f.orgA)
	upstream := newRecordingUpstream(t)
	host := "unreadable-" + f.suffix + ".example.test"
	route := f.seedProxyRoute(t, f.orgA, host, upstream.srv.URL)
	live := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, started: time.Now().Add(-time.Minute), dated: true})

	// Allowed: the mark can be read and does not reach the session.
	if a := probe.proxy(host, live.token); a.code != http.StatusOK {
		t.Fatalf("with the mark readable, at the proxy: %d %q", a.code, a.body)
	}
	if a := probe.decide(host, live.token); a.code != http.StatusOK {
		t.Fatalf("with the mark readable, at forward-auth: %d %q", a.code, a.body)
	}
	seen := upstream.count()

	// Refused: the mark cannot be read. Each enforcement point answers 503, keeps
	// the cookie, forwards nothing and leaves the session in place.
	markFault.on.Store(true)
	for name, a := range map[string]probeAnswer{
		"the proxy":             probe.proxy(host, live.token),
		"forward-auth":          probe.decide(host, live.token),
		"/access/.auth/session": probe.session(host, live.token),
	} {
		if a.code != http.StatusServiceUnavailable || !strings.Contains(a.body, "access could not be verified") {
			t.Errorf("%s with the mark unreadable: %d %q, want 503 access could not be verified", name, a.code, a.body)
		}
		if setsProxyCookie(a.header) {
			t.Errorf("%s with the mark unreadable: the cookie was cleared or changed", name)
		}
	}
	if upstream.count() != seen {
		t.Errorf("with the mark unreadable the application was reached: %d requests, want %d", upstream.count(), seen)
	}
	if !f.blobStored(t, e, live) || f.rowRevoked(t, live.id) {
		t.Error("with the mark unreadable the session was ended")
	}

	// The outage ends and the same cookie works again: the session survived it.
	markFault.on.Store(false)
	if a := probe.proxy(host, live.token); a.code != http.StatusOK {
		t.Errorf("after the mark is readable again, at the proxy: %d %q, want 200", a.code, a.body)
	}

	// A marker that does not parse is the same answer as one that cannot be read.
	noise := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.superA, route: route})
	if err := split.revoke.Set(context.Background(), revocation.UserTokensRevokedAtKey(f.superA), "not-a-time", time.Hour).Err(); err != nil {
		t.Fatalf("write an unparseable marker: %v", err)
	}
	if a := probe.proxy(host, noise.token); a.code != http.StatusServiceUnavailable {
		t.Errorf("an unparseable marker at the proxy: %d %q, want 503", a.code, a.body)
	}

	// The session store cannot be read: 503, not the sign-in redirect that would
	// send a signed-in person to a sign-in that cannot complete either.
	blobFault.on.Store(true)
	if a := probe.proxy(host, live.token); a.code != http.StatusServiceUnavailable || refusedToSignIn(a) {
		t.Errorf("the session store unreadable, at the proxy: %d, want 503", a.code)
	}
	if a := probe.decide(host, live.token); a.code != http.StatusServiceUnavailable {
		t.Errorf("the session store unreadable, at forward-auth: %d, want 503", a.code)
	}
	blobFault.on.Store(false)
	if upstream.count() != seen+1 {
		t.Errorf("the application was reached %d times, want %d (the request after the outage)", upstream.count(), seen+1)
	}
}

// A COOKIE THAT NAMES NO LIVE SESSION IS REMOVED WHEN IT IS REFUSED.
func TestADeadProxyCookieIsCleared(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	probe := newMarkProbe(t, e, f.adminA, f.orgA)
	upstream := newRecordingUpstream(t)
	host := "dead-" + f.suffix + ".example.test"
	idleHost := "dead-idle-" + f.suffix + ".example.test"
	route := f.seedProxyRoute(t, f.orgA, host, upstream.srv.URL)
	idleRoute := f.seedProxyRoute(t, f.orgA, idleHost, upstream.srv.URL)
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE proxy_routes SET idle_timeout = 60 WHERE id = $1::uuid`, idleRoute); err != nil {
		t.Fatalf("set an idle timeout: %v", err)
	}

	// Allowed: a live session's answers leave the cookie alone.
	live := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, started: time.Now().Add(-time.Minute), dated: true})
	if a := probe.proxy(host, live.token); a.code != http.StatusOK || setsProxyCookie(a.header) {
		t.Errorf("a live session at the proxy: %d, cookie touched=%v, want 200 and no cookie change", a.code, setsProxyCookie(a.header))
	}
	if a := probe.decide(host, live.token); a.code != http.StatusOK || setsProxyCookie(a.header) {
		t.Errorf("a live session at forward-auth: %d, cookie touched=%v, want 200 and no cookie change", a.code, setsProxyCookie(a.header))
	}

	// Refused: each cookie that names no live session is refused and cleared.
	expired := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, dated: true,
		started: time.Now().Add(-time.Minute), expires: time.Now().Add(-time.Minute)})
	revoked := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: route, dated: true, started: time.Now().Add(-time.Minute)})
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE proxy_sessions SET revoked = true WHERE id = $1::uuid`, revoked.id); err != nil {
		t.Fatalf("revoke the row: %v", err)
	}
	if err := e.svc.redis.Client.Del(context.Background(), "proxy_session:"+hashToken(revoked.token)).Err(); err != nil {
		t.Fatalf("delete the blob as an admin revocation does: %v", err)
	}
	idleProxy := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: idleRoute, dated: true,
		started: time.Now().Add(-3 * time.Hour), lastActive: time.Now().Add(-2 * time.Hour)})
	idleDecide := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: idleRoute, dated: true,
		started: time.Now().Add(-3 * time.Hour), lastActive: time.Now().Add(-2 * time.Hour)})

	seen := upstream.count()
	refused := []struct {
		name string
		ask  func() probeAnswer
	}{
		{"a cookie no session was issued for, at the proxy", func() probeAnswer { return probe.proxy(host, "never-issued-"+f.suffix) }},
		{"a cookie no session was issued for, at forward-auth", func() probeAnswer { return probe.decide(host, "never-issued-"+f.suffix) }},
		{"an expired session, at the proxy", func() probeAnswer { return probe.proxy(host, expired.token) }},
		{"an expired session, at forward-auth", func() probeAnswer { return probe.decide(host, expired.token) }},
		{"an admin-revoked session, at the proxy", func() probeAnswer { return probe.proxy(host, revoked.token) }},
		{"an admin-revoked session, at forward-auth", func() probeAnswer { return probe.decide(host, revoked.token) }},
		{"an idle-expired session, at the proxy", func() probeAnswer { return probe.proxy(idleHost, idleProxy.token) }},
		{"an idle-expired session, at forward-auth", func() probeAnswer { return probe.decide(idleHost, idleDecide.token) }},
	}
	for _, r := range refused {
		a := r.ask()
		if !refusedToSignIn(a) {
			t.Errorf("%s: %d to %q, want a redirect to sign in", r.name, a.code, a.header.Get("Location"))
		}
		if !clearsProxyCookie(a.header) {
			t.Errorf("%s: the answer does not clear the session cookie", r.name)
		}
	}
	if upstream.count() != seen {
		t.Errorf("a refused cookie reached the application: %d requests, want %d", upstream.count(), seen)
	}
}
