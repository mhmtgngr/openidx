package access

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// THE KILL SWITCH ENDS THE USER'S APPLICATION SESSIONS.
//
// It severed the user's IAM sessions, refresh tokens and PAM state, but left the
// proxy sessions the user held on published applications: their blobs were never
// deleted, and nothing on the proxy path read the revocation mark. A killed user
// kept every application open until the blob expired, up to twelve hours after
// sign-in. Driven through the route, over a real listener, with sessions on two
// routes of the user's organization, one on another organization's route, and a
// bystander on the first route.
func TestTheKillSwitchEndsTheUsersProxySessions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	split := newSplitRedis(t)
	hook := &sessionRedisHook{}
	split.session.AddHook(hook)
	e := f.serveReplica(t, split.session, split.revoke)
	probe := newMarkProbe(t, e, f.adminA, f.orgA)
	admin := e.caller(f.adminA, f.orgA, "admin")
	upstream := newRecordingUpstream(t)

	hostA1 := "kill-a1-" + f.suffix + ".example.test"
	hostA2 := "kill-a2-" + f.suffix + ".example.test"
	hostB := "kill-b-" + f.suffix + ".example.test"
	routeA1 := f.seedProxyRoute(t, f.orgA, hostA1, upstream.srv.URL)
	routeA2 := f.seedProxyRoute(t, f.orgA, hostA2, upstream.srv.URL)
	routeB := f.seedProxyRoute(t, f.orgB, hostB, upstream.srv.URL)

	started := time.Now().Add(-time.Minute)
	target1 := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: routeA1, started: started, dated: true})
	target2 := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.userA, route: routeA2, started: started, dated: true})
	target3 := f.seedMarkSession(t, e, markSession{org: f.orgB, user: f.userA, route: routeB, started: started, dated: true})
	bystander := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.adminA, route: routeA1, started: started, dated: true})

	// Allowed before the press: every session reaches its application.
	for _, s := range []struct {
		name, host string
		sess       liveProxySession
	}{
		{"the first application", hostA1, target1},
		{"the second application", hostA2, target2},
		{"the other organization's application", hostB, target3},
		{"a colleague's session", hostA1, bystander},
	} {
		if a := probe.proxy(s.host, s.sess.token); a.code != http.StatusOK || a.body != "upstream-ok" {
			t.Fatalf("before the press, %s at the proxy: %d %q", s.name, a.code, a.body)
		}
	}
	if a := probe.decide(hostA1, target1.token); a.code != http.StatusOK {
		t.Fatalf("before the press, forward-auth: %d %q", a.code, a.body)
	}

	press := func(user string) KillSwitchResult {
		t.Helper()
		code, body := e.do(admin, http.MethodPost, "/api/v1/access/users/"+user+"/kill-switch", `{"reason":"compromise suspected"}`)
		if code != http.StatusOK {
			t.Fatalf("kill switch: %d %s", code, body)
		}
		var res KillSwitchResult
		if err := json.Unmarshal([]byte(body), &res); err != nil {
			t.Fatalf("decode the kill switch result: %v: %s", err, body)
		}
		return res
	}
	res := press(f.userA)
	// Four rows: the three this test seeds (the other organization's too) and the
	// live row the fixture already gives this user, which has no blob.
	if res.ProxySessionsRevoked != 4 {
		t.Errorf("proxy sessions revoked: %d, want 4 (the three seeded here and the fixture's own)", res.ProxySessionsRevoked)
	}
	if warnedStep(res, "revoke_proxy_sessions") {
		t.Errorf("a clean press warned about application sessions: %v", res.Warnings)
	}

	// Refused: the user's next request on each host gets 401, is not forwarded,
	// and clears the cookie; the rows read revoked and the blobs are gone.
	seen := upstream.count()
	for _, s := range []struct {
		name, host string
		sess       liveProxySession
	}{
		{"the first application", hostA1, target1},
		{"the second application", hostA2, target2},
		{"the other organization's application", hostB, target3},
	} {
		a := probe.proxy(s.host, s.sess.token)
		if a.code != http.StatusUnauthorized || !clearsProxyCookie(a.header) {
			t.Errorf("%s after the press: %d, cookie cleared=%v, want 401 and the cookie cleared", s.name, a.code, clearsProxyCookie(a.header))
		}
		if !f.rowRevoked(t, s.sess.id) {
			t.Errorf("%s: the row does not read revoked", s.name)
		}
		if f.blobStored(t, e, s.sess) {
			t.Errorf("%s: the blob is still stored", s.name)
		}
	}
	if a := probe.decide(hostA1, target1.token); a.code != http.StatusUnauthorized {
		t.Errorf("the killed user at forward-auth: %d %q, want 401", a.code, a.body)
	}
	if a := probe.decide(hostA2, target2.token); a.code != http.StatusUnauthorized {
		t.Errorf("the killed user at forward-auth on the second application: %d %q, want 401", a.code, a.body)
	}
	if upstream.count() != seen {
		t.Errorf("a killed session reached an application: %d requests, want %d", upstream.count(), seen)
	}

	// Allowed: the bystander keeps the session the press did not name.
	if a := probe.proxy(hostA1, bystander.token); a.code != http.StatusOK {
		t.Errorf("the bystander at the proxy after the press: %d %q, want 200", a.code, a.body)
	}
	if a := probe.decide(hostA1, bystander.token); a.code != http.StatusOK {
		t.Errorf("the bystander at forward-auth after the press: %d, want 200", a.code)
	}
	if f.rowRevoked(t, bystander.id) || !f.blobStored(t, e, bystander) {
		t.Error("the bystander's session was ended by a press for someone else")
	}

	code, body := e.do(admin, http.MethodGet, "/api/v1/access/sessions", "")
	if code != http.StatusOK {
		t.Fatalf("list sessions: %d %s", code, body)
	}
	if !strings.Contains(body, bystander.id) {
		t.Error("the sessions list no longer shows the bystander's session")
	}
	for _, s := range []liveProxySession{target1, target2} {
		if strings.Contains(body, s.id) {
			t.Errorf("the sessions list still shows a session the press ended (%s)", s.id)
		}
	}

	if again := press(f.userA); again.ProxySessionsRevoked != 0 {
		t.Errorf("a second press revoked %d proxy sessions, want 0", again.ProxySessionsRevoked)
	}

	// Redis refuses the delete: the rows read revoked, the blob stays, and the
	// mark still refuses the session on the next request.
	stuck := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.superA, route: routeA1, started: started, dated: true})
	hook.failDel.Store(true)
	res = press(f.superA)
	hook.failDel.Store(false)
	if res.ProxySessionsRevoked != 1 || !warnedStep(res, "revoke_proxy_sessions") {
		t.Errorf("with the delete refused: %d revoked, warnings %v, want 1 and a revoke_proxy_sessions warning", res.ProxySessionsRevoked, res.Warnings)
	}
	if !f.blobStored(t, e, stuck) {
		t.Error("with the delete refused the blob is gone")
	}
	seen = upstream.count()
	if a := probe.proxy(hostA1, stuck.token); a.code != http.StatusUnauthorized {
		t.Errorf("the session the delete was refused for, at the proxy: %d %q, want 401", a.code, a.body)
	}
	if upstream.count() != seen {
		t.Error("the session the delete was refused for reached the application")
	}

	// A second replica over the same database and Redis refuses the session the
	// first one ended, and served it before the press.
	replicaUser := f.seedExtraUser(t, f.orgA, "replica")
	replicaSession := f.seedMarkSession(t, e, markSession{org: f.orgA, user: replicaUser, route: routeA1, started: started, dated: true})
	replica := f.serveReplica(t, split.session, split.revoke)
	replicaProbe := newMarkProbe(t, replica, f.adminA, f.orgA)
	if a := replicaProbe.proxy(hostA1, replicaSession.token); a.code != http.StatusOK {
		t.Fatalf("the second replica before the press: %d %q", a.code, a.body)
	}
	if got := press(replicaUser); got.ProxySessionsRevoked != 1 {
		t.Fatalf("press for the replica's user: %d revoked, want 1", got.ProxySessionsRevoked)
	}
	if a := replicaProbe.proxy(hostA1, replicaSession.token); a.code != http.StatusUnauthorized {
		t.Errorf("the second replica after the first replica's press: %d %q, want 401", a.code, a.body)
	}
}

// THE KILL SWITCH'S APPLICATION SESSIONS ARE ENDED EVEN WHEN THE MARK CANNOT BE WRITTEN.
//
// With the revocation Redis down the press cannot write the mark, so the
// application session is refused by its own row and blob alone: the blob is
// deleted and the next request is answered 503, because the mark it would be
// refused by cannot be read. Nothing is forwarded in either case.
func TestTheKillSwitchEndsApplicationSessionsWhenTheRevocationRedisIsDown(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	split := newSplitRedis(t)
	e := f.serveReplica(t, split.session, split.revoke)
	probe := newMarkProbe(t, e, f.adminA, f.orgA)
	admin := e.caller(f.adminA, f.orgA, "admin")
	upstream := newRecordingUpstream(t)
	host := "kill-down-" + f.suffix + ".example.test"
	route := f.seedProxyRoute(t, f.orgA, host, upstream.srv.URL)
	session := f.seedMarkSession(t, e, markSession{org: f.orgA, user: f.operatorA, route: route, started: time.Now().Add(-time.Minute), dated: true})
	if a := probe.proxy(host, session.token); a.code != http.StatusOK {
		t.Fatalf("before the press: %d %q", a.code, a.body)
	}

	split.revokeSrv.Close()
	code, body := e.do(admin, http.MethodPost, "/api/v1/access/users/"+f.operatorA+"/kill-switch", `{"reason":"compromise suspected"}`)
	if code != http.StatusOK {
		t.Fatalf("kill switch with the revocation Redis down: %d %s", code, body)
	}
	var res KillSwitchResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if res.ProxySessionsRevoked != 1 {
		t.Errorf("proxy sessions revoked: %d, want 1", res.ProxySessionsRevoked)
	}
	if !warnedStep(res, "revoke_access_tokens") {
		t.Errorf("the mark could not be written and the press did not say so: %v", res.Warnings)
	}
	if warnedStep(res, "revoke_proxy_sessions") {
		t.Errorf("the blob was deleted, yet the press warned that it was not: %v", res.Warnings)
	}
	if f.blobStored(t, e, session) {
		t.Error("the blob is still stored")
	}

	seen := upstream.count()
	a := probe.proxy(host, session.token)
	if a.code != http.StatusServiceUnavailable || !strings.Contains(a.body, "access could not be verified") {
		t.Errorf("after the press with the mark unreadable: %d %q, want 503", a.code, a.body)
	}
	if setsProxyCookie(a.header) {
		t.Error("the cookie was cleared while the mark could not be read")
	}
	if upstream.count() != seen {
		t.Error("the killed session reached the application")
	}
}

// warnedStep reports whether a kill switch result carries a warning for step.
func warnedStep(res KillSwitchResult, step string) bool {
	for _, w := range res.Warnings {
		if strings.HasPrefix(w, step+":") {
			return true
		}
	}
	return false
}

// seedExtraUser adds a user to org, for a test that needs one more than the fixture has.
func (f *adminGateFixture) seedExtraUser(t *testing.T, org, name string) string {
	t.Helper()
	var id string
	if err := f.db.Pool.QueryRow(f.ctx, `
		INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1::uuid, $2, $3, true) RETURNING id::text`,
		org, name+"-"+f.suffix, name+"-"+f.suffix+"@example.test").Scan(&id); err != nil {
		t.Fatalf("seed user %s: %v", name, err)
	}
	return id
}
