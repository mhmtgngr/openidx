package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// twoBrokers gives the fixture two brokers that number their connections
// independently, as real ones do, with shared-account sessions.
func (f *externalPamFixture) twoBrokers() (direct, overlay *fakeBroker) {
	f.t.Helper()
	direct = f.broker
	overlay, url := newFakeBroker(f.t)
	f.svc.guacamoleClient.perUserIdentities = false
	f.svc.guacamoleZitiClient.perUserIdentities = false
	f.svc.guacamoleZitiClient.baseURL, f.svc.guacamoleZitiClient.publicBaseURL = url, url
	return direct, overlay
}

func (f *externalPamFixture) adminDo(method, path string) (int, string) {
	f.t.Helper()
	r := f.router(f.admin, "admin")
	r.POST("/pam/sessions/:id/end", f.svc.handlePamEndSession)
	r.POST("/pam/entries/:id/ziti/disable", f.svc.handlePamDisableZiti)
	r.DELETE("/pam/entries/:id", f.svc.handlePamDeleteEntry)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(`{}`)))
	return w.Code, w.Body.String()
}

func (f *externalPamFixture) launch(user, entry string) (conn, session string) {
	f.t.Helper()
	code, body := f.call(user, http.MethodPost, "/pam/entries/"+entry+"/connect", "{}", "admin")
	if code != http.StatusOK {
		f.t.Fatalf("connect: %d %v", code, body)
	}
	conn, _ = body["connection_id"].(string)
	session, _ = body["session_id"].(string)
	return conn, session
}

// A session belongs to the broker it was launched on, and a connection id of
// one broker is never used on the other, where it is someone else's.
func TestAPamSessionKeepsItsBroker(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, overlay := f.twoBrokers()
	foreign := &fakeBrokerConn{ID: "1", Name: "pam-someone-else", Params: map[string]string{"hostname": "theirs"}}
	direct.conns["1"], direct.nextID = foreign, 1

	entry := f.entry("moving", "ssh", "ziti", 22, `{}`)
	conn, session := f.launch(f.operator, entry)
	if conn != "1" {
		t.Fatalf("overlay connection %q, want 1", conn)
	}
	if got := f.scalar(`SELECT broker FROM pam_entry_sessions WHERE id = $1`, session); got != "ziti" {
		t.Errorf("recorded broker %q, want ziti", got)
	}

	// The reach mode changes under a live session (as it could before this):
	// the session is still ended on the broker that serves it.
	theirs := direct.serving("1", "guacadmin")
	mine := overlay.serving("1", "guacadmin")
	f.exec(`UPDATE pam_entries SET reach_mode = 'direct' WHERE id = $1`, entry)
	if code, body := f.adminDo(http.MethodPost, "/pam/sessions/"+session+"/end"); code != http.StatusOK {
		t.Fatalf("end: %d %s", code, body)
	}
	if overlay.isServing(mine) || !direct.isServing(theirs) {
		t.Errorf("own cut=%v, the other broker's connection 1 still served=%v", !overlay.isServing(mine), direct.isServing(theirs))
	}
	f.exec(`UPDATE pam_entries SET reach_mode = 'ziti' WHERE id = $1`, entry)

	// Moving the entry ends its live sessions first, or does not happen.
	_, session = f.launch(f.operator, entry)
	mine = overlay.serving("1", "guacadmin")
	overlay.failTerminate = true
	if code, body := f.adminDo(http.MethodPost, "/pam/entries/"+entry+"/ziti/disable"); code != http.StatusBadGateway {
		t.Errorf("a move with a session that cannot be cut: %d %s, want 502", code, body)
	}
	if got := f.scalar(`SELECT reach_mode FROM pam_entries WHERE id = $1`, entry); got != "ziti" {
		t.Errorf("the refused move left reach %q", got)
	}
	overlay.failTerminate = false
	if code, body := f.adminDo(http.MethodPost, "/pam/entries/"+entry+"/ziti/disable"); code != http.StatusOK {
		t.Fatalf("disable: %d %s", code, body)
	}
	if overlay.isServing(mine) || f.rowStatus(session) != "ended" || !direct.isServing(theirs) {
		t.Errorf("after the move: own served=%v row=%s theirs served=%v", overlay.isServing(mine), f.rowStatus(session), direct.isServing(theirs))
	}
	if got := f.scalar(`SELECT COALESCE(guacamole_connection_id, '') FROM pam_entries WHERE id = $1`, entry); got != "" {
		t.Errorf("the move kept connection id %q", got)
	}

	// A stored id that names another connection on this broker is not reused.
	f.exec(`UPDATE pam_entries SET guacamole_connection_id = '1' WHERE id = $1`, entry)
	conn, _ = f.launch(f.operator, entry)
	if conn == "1" || direct.conns["1"].Name != "pam-someone-else" || direct.conns["1"].Params["hostname"] != "theirs" {
		t.Errorf("launch used %q and left connection 1 as %+v", conn, direct.conns["1"])
	}
	if again, _ := f.launch(f.operator, entry); again != conn {
		t.Errorf("a second launch made a new connection: %q then %q", conn, again)
	}
}

// A Windows app on a pool has a connection per host: its stored id is not
// carried to another host's.
func TestAWindowsAppHasAConnectionPerHost(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, second := f.twoBrokers()
	for _, b := range []*fakeBroker{direct, second} {
		b.conns["1"], b.nextID = &fakeBrokerConn{ID: "1", Name: "pam-someone-else"}, 1
	}
	a := f.entry("poola", "rdp", "direct", 3389, `{}`)
	b := f.entry("poolb", "rdp", "ziti", 3389, `{}`)
	pool := f.scalar(`INSERT INTO windows_app_pools (org_id, name) VALUES ($1, $2) RETURNING id::text`, f.org, "pool-"+f.suffix)
	for _, h := range []string{a, b} {
		f.exec(`INSERT INTO windows_app_pool_members (org_id, pool_id, host_entry_id, max_sessions) VALUES ($1, $2, $3, 1)`, f.org, pool, h)
	}
	app := f.scalar(`INSERT INTO windows_apps (org_id, pool_id, alias, display_name) VALUES ($1, $2, 'calc', 'Calc') RETURNING id::text`, f.org, pool)
	// What an earlier launch left: an id that names another's connection.
	f.exec(`UPDATE windows_apps SET guac_connection_id = '1' WHERE id = $1`, app)
	hosts := map[string]bool{}
	for _, user := range []string{f.operator, f.admin} {
		code, body := f.call(user, http.MethodPost, "/pam/apps/"+app+"/launch", "{}", "admin")
		if code != http.StatusOK {
			t.Fatalf("launch: %d %v", code, body)
		}
		hosts[body["host_entry_id"].(string)] = true
	}
	if len(hosts) != 2 {
		t.Fatalf("both launches went to one host: %v", hosts)
	}
	// One connection on each broker, named for its own host; the other's
	// connection 1 is what it was.
	for name, br := range map[string]*fakeBroker{"pam-" + a + "-app-" + app: direct, "pam-" + b + "-app-" + app: second} {
		if br.conn(name) == nil || br.conns["1"].Name != "pam-someone-else" {
			t.Errorf("%s: own connection %v, connection 1 named %q", name, br.conn(name) != nil, br.conns["1"].Name)
		}
	}
}

// A connect URL outlives its session: what is opened after the end is cut by
// the sweep, and nothing else is.
func TestAConnectionOpenedAfterItsSessionEndedIsCut(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, overlay := f.twoBrokers()
	entry := f.entry("late", "ssh", "direct", 22, `{}`)
	conn, session := f.launch(f.operator, entry)
	if code, body := f.adminDo(http.MethodPost, "/pam/sessions/"+session+"/end"); code != http.StatusOK {
		t.Fatalf("end: %d %s", code, body)
	}
	opened := direct.serving(conn, "guacadmin")

	// Not yet past the grace, unknown to the ledger, the same id on the other
	// broker, and a live session: all left alone. A route's own record is no
	// session: it stays active when the session behind it is ended.
	fresh := direct.serving(conn, "guacadmin")
	direct.active[fresh] = fakeBrokerActive{Conn: conn, User: "guacadmin", Started: time.Now().UnixMilli()}
	unknown := direct.serving("unledgered", "guacadmin")
	otherBroker := overlay.serving(conn, "guacadmin")
	liveEntry := f.entry("stilllive", "ssh", "direct", 22, `{}`)
	liveConn, _ := f.launch(f.operator, liveEntry)
	live := direct.serving(liveConn, "guacadmin")
	route := f.scalar(`INSERT INTO proxy_routes (org_id, name, from_url, to_url) VALUES ($1, $2::text, 'https://' || $2::text || '.example.test', 'ssh://target.example.test:22') RETURNING id::text`,
		f.org, "late-"+f.suffix)
	record := f.scalar(`INSERT INTO guacamole_connections (route_id, org_id, guacamole_connection_id, protocol, hostname, port)
		VALUES ($1, $2, '71', 'ssh', 'target.example.test', 22) RETURNING id::text`, route, f.org)
	f.exec(`INSERT INTO guacamole_sessions (org_id, connection_id, user_id, status) VALUES ($1, $2, $3, 'active')`, f.org, record, f.operator)
	f.exec(`INSERT INTO pam_entry_sessions (org_id, entry_id, user_id, protocol, guac_connection_id, status, ended_at, broker)
		VALUES ($1, $2, $3, 'ssh', '71', 'ended', NOW(), 'direct')`, f.org, entry, f.operator)
	routed := direct.serving("71", "guacadmin")

	f.svc.runLifecycleEnforcement(orgctx.WithBypassRLS(f.octx()))

	if direct.isServing(opened) {
		t.Error("the connection opened after its session ended is still served")
	}
	if direct.isServing(routed) {
		t.Error("a route connection opened after its session ended is still served")
	}
	for name, id := range map[string]string{"inside the grace": fresh, "unknown to the ledger": unknown, "a live session": live} {
		if !direct.isServing(id) {
			t.Errorf("%s: cut", name)
		}
	}
	if !overlay.isServing(otherBroker) {
		t.Error("the other broker's connection of the same id was cut")
	}
	if n := f.scalar(`SELECT count(*)::text FROM unified_audit_events WHERE event_type = 'pam.session_connection_cut' AND details->>'session_id' = $1`, session); n != "1" {
		t.Errorf("audit events for the cut: %s", n)
	}
}

// The kill switch cuts what the user's ended sessions' connections serve. On a
// shared one it cannot tell whose it is, so another user's goes too, and ends.
func TestTheKillSwitchCutsEndedSessionsConnections(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, _ := f.twoBrokers()
	alone := f.liveRow(f.org, f.operator, "direct", "81", "")
	shared := f.liveRow(f.org, f.operator, "direct", "82", "")
	theirs := f.liveRow(f.org, f.admin, "direct", "82", "")
	f.exec(`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW() WHERE id = ANY($1::uuid[])`, []string{alone, shared})
	a, b := direct.serving("81", "guacadmin"), direct.serving("82", "guacadmin")
	f.svc.endUserPamEntrySessions(f.octx(), f.org, f.operator, sessionEndKillSwitch, f.admin, func(step string, err error) { t.Log(step, err) })
	if direct.isServing(a) {
		t.Error("the ended session's connection is still served")
	}
	if direct.isServing(b) || f.rowStatus(theirs) != "ended" {
		t.Errorf("the shared connection: served=%v, the other user's row %s; want cut and ended", direct.isServing(b), f.rowStatus(theirs))
	}
}

// A shared connection another user has an active session on is not ended for
// one of them, served or not; once it is the user's alone, it is. A launch that
// cannot replace its session says why.
func TestASharedSessionNothingServesCanBeEnded(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, _ := f.twoBrokers()
	host := f.entry("one", "rdp", "direct", 3389, `{}`)
	app := f.scalar(`INSERT INTO windows_apps (org_id, host_entry_id, alias, display_name) VALUES ($1, $2, 'calc', 'Calc') RETURNING id::text`, f.org, host)
	// The other user's row is on another host, on the connection the app had
	// for every host before it had one per host.
	row := func(entry, user string) string {
		return f.scalar(`INSERT INTO pam_entry_sessions (org_id, entry_id, user_id, protocol, guac_connection_id)
			VALUES ($1, $2, $3, 'rdp', '91') RETURNING id::text`, f.org, entry, user)
	}
	mine := row(host, f.operator)
	theirs := row(f.entry("two", "rdp", "direct", 3389, `{}`), f.admin)
	served := direct.serving("91", "guacadmin")
	replace := func() (int, map[string]interface{}) {
		return f.call(f.operator, http.MethodPost, "/pam/apps/"+app+"/launch?replace="+mine, "{}")
	}
	f.exec(`INSERT INTO pam_entry_grants (org_id, entry_id, principal_type, principal_id, actions)
		VALUES ($1, $2, 'user', $3, '{connect}') ON CONFLICT DO NOTHING`, f.org, host, f.operator)
	if code, body := replace(); code != http.StatusConflict || body["code"] != "session_shared" || f.rowStatus(mine) != "active" {
		t.Errorf("replacing a shared, served session: %d %v, want 409 session_shared", code, body)
	}
	delete(direct.active, served)
	if code, body := replace(); code != http.StatusConflict || body["code"] != "session_shared" || f.rowStatus(mine) != "active" {
		t.Errorf("replacing beside another user's session nothing serves yet: %d %v, want 409 session_shared", code, body)
	}
	f.exec(`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW() WHERE id = $1`, theirs)
	broken := f.svc.guacamoleClient.baseURL
	f.svc.guacamoleClient.baseURL = "http://127.0.0.1:1"
	if code, body := replace(); code != http.StatusBadGateway || body["code"] != "session_not_ended" {
		t.Errorf("replacing while the broker cannot be asked: %d %v, want 502 session_not_ended", code, body)
	}
	f.svc.guacamoleClient.baseURL = broken
	if code, body := replace(); code != http.StatusOK || f.rowStatus(mine) != "ended" {
		t.Errorf("replacing a session nothing serves: %d %v, row %s", code, body, f.rowStatus(mine))
	}
}

// ginFor is a request context of user in org, for a handler helper.
func (f *externalPamFixture) ginFor(org, user string) *gin.Context {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil).WithContext(
		orgctx.With(context.Background(), orgctx.Org{ID: org}))
	c.Set("user_id", user)
	c.Set("org_id", org)
	c.Set("roles", []string{"admin"})
	return c
}

// A connection two organizations' records name is the install
// administrator's to see, and no tenant's.
func TestAContestedConnectionIsTheInstallAdministrators(t *testing.T) {
	f := newExternalPamFixture(t)
	orgB, adminB := f.otherOrg()
	f.liveRow(f.org, f.operator, "direct", "7", "")
	f.liveRow(orgB, adminB, "direct", "7", "")
	seen := func(org, user string) int {
		t.Helper()
		ctx := f.ginFor(org, user)
		out, err := f.svc.visibleGuacSessions(ctx, "direct", []GuacActiveSession{{Identifier: "x", ConnectionIdentifier: "7"}})
		if err != nil {
			t.Fatal(err)
		}
		return len(out)
	}
	if n := seen(f.org, f.admin); n != 1 {
		t.Errorf("the install administrator sees %d, want 1", n)
	}
	if n := seen(orgB, adminB); n != 0 {
		t.Errorf("a tenant administrator sees %d, want 0", n)
	}
}

// Deleting an entry ends its sessions first and deletes its own connections,
// by name, on the broker that has them.
func TestDeletingAnEntryEndsItsSessions(t *testing.T) {
	f := newExternalPamFixture(t)
	direct, overlay := f.twoBrokers()
	direct.conns["1"], direct.nextID = &fakeBrokerConn{ID: "1", Name: "pam-someone-else"}, 1
	entry := f.entry("doomed", "ssh", "ziti", 22, `{}`)
	conn, session := f.launch(f.operator, entry)
	served := overlay.serving(conn, "guacadmin")

	overlay.failTerminate = true
	if code, body := f.adminDo(http.MethodDelete, "/pam/entries/"+entry); code != http.StatusBadGateway {
		t.Errorf("delete with a session that cannot be cut: %d %s, want 502", code, body)
	}
	if f.rowStatus(session) != "active" {
		t.Error("the refused delete touched the session")
	}
	overlay.failTerminate = false
	if code, body := f.adminDo(http.MethodDelete, "/pam/entries/"+entry); code != http.StatusOK && code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", code, body)
	}
	if overlay.isServing(served) {
		t.Error("the deleted entry's session is still served")
	}
	if overlay.conn("pam-"+entry) != nil || direct.conns["1"] == nil {
		t.Errorf("own connection left=%v, the other's left=%v", overlay.conn("pam-"+entry) != nil, direct.conns["1"] != nil)
	}
}

// Ending one user's session takes the connection from that user's account,
// not from whoever launched last, and before the cut.
func TestTerminatingRevokesTheEndedSessionsAccount(t *testing.T) {
	f := newExternalPamFixture(t)
	f.liveRow(f.org, f.operator, "direct", "31", "account-x")
	f.liveRow(f.org, f.admin, "direct", "31", "account-y")
	x := f.broker.serving("31", "account-x")
	f.broker.serving("31", "account-y")
	r := f.router(f.admin, "admin")
	r.POST("/guacamole/sessions/:id/terminate", f.svc.handleTerminateGuacSession)
	f.broker.failTerminate = true
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/guacamole/sessions/"+x+"/terminate", strings.NewReader("{}")))
	if got := strings.Join(f.broker.revoked, ","); got != "account-x" {
		t.Errorf("revoked %q (even with the cut refused), want account-x", got)
	}
}

// An approval is spent only on a launch that happens.
func TestAFailedLaunchGivesTheApprovalBack(t *testing.T) {
	f := newExternalPamFixture(t)
	entry := f.entry("approved", "ssh", "direct", 22, `{}`)
	f.exec(`UPDATE pam_entries SET require_approval = true WHERE id = $1`, entry)
	approval := f.scalar(`INSERT INTO pam_entry_access_requests (org_id, entry_id, requester_id, status)
		VALUES ($1, $2, $3, 'approved') RETURNING id::text`, f.org, entry, f.operator)
	status := func() string {
		return f.scalar(`SELECT status FROM pam_entry_access_requests WHERE id = $1`, approval)
	}
	app := f.scalar(`INSERT INTO windows_apps (org_id, host_entry_id, alias, display_name) VALUES ($1, $2, 'calc', 'Calc') RETURNING id::text`, f.org, entry)
	f.broker.failAccounts = true
	for _, path := range []string{"/pam/entries/" + entry + "/connect", "/pam/apps/" + app + "/launch"} {
		if code, body := f.call(f.operator, http.MethodPost, path, "{}"); code != http.StatusServiceUnavailable {
			t.Fatalf("%s with the broker refusing: %d %v", path, code, body)
		}
		if got := status(); got != "approved" {
			t.Errorf("%s failed and the approval is %s", path, got)
		}
	}
	f.broker.failAccounts = false
	f.launchAsUser(f.operator, entry)
	if got := status(); got != "consumed" {
		t.Errorf("after a launch the approval is %s", got)
	}
}

// launchAsUser connects as a user who is not an administrator.
func (f *externalPamFixture) launchAsUser(user, entry string) {
	f.t.Helper()
	if code, body := f.call(user, http.MethodPost, "/pam/entries/"+entry+"/connect", "{}"); code != http.StatusOK {
		f.t.Fatalf("connect: %d %v", code, body)
	}
}

// Someone of another organization is refused before anything is spent where
// sessions run under per-user accounts.
func TestAForeignAdministratorIsToldWhyTheyCannotLaunch(t *testing.T) {
	f := newExternalPamFixture(t)
	_, foreign := f.otherOrg()
	entry := f.entry("abroad", "ssh", "direct", 22, `{}`)
	app := f.scalar(`INSERT INTO windows_apps (org_id, host_entry_id, alias, display_name) VALUES ($1, $2, 'calc', 'Calc') RETURNING id::text`, f.org, entry)
	for _, path := range []string{"/pam/entries/" + entry + "/connect", "/pam/apps/" + app + "/launch"} {
		code, body := f.call(foreign, http.MethodPost, path, "{}", "admin")
		if code != http.StatusForbidden || body["code"] != codeBrokerIdentityOtherOrg {
			t.Errorf("%s: %d %v, want 403 %s", path, code, body, codeBrokerIdentityOtherOrg)
		}
	}
	if len(f.broker.conns) != 0 {
		t.Errorf("the refused launch made connections: %v", f.broker.conns)
	}
	f.launch(f.operator, entry)
	// Under the shared account there is no account to make, and it launches.
	f.svc.guacamoleClient.perUserIdentities = false
	f.launch(foreign, entry)
}

// One approval, one run of the gated tool, however many ask at once.
func TestAToolApprovalIsSpentOnce(t *testing.T) {
	f := newExternalPamFixture(t)
	server := f.scalar(`INSERT INTO mcp_servers (org_id, name, upstream_url) VALUES ($1, $2, 'http://localhost:1') RETURNING id::text`,
		f.org, "once-"+uuid.NewString())
	body := []byte(`{"env":"prod"}`)
	for round := range 20 {
		id, _, err := f.svc.createOrGetPendingToolApproval(f.octx(), f.org, server, "deploy", "agent1", "sub", body)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`UPDATE mcp_tool_approvals SET status = 'approved' WHERE id = $1`, id)
		var wg sync.WaitGroup
		var mu sync.Mutex
		spent := 0
		start := make(chan struct{})
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, err := f.svc.consumeApprovedToolCall(f.octx(), f.org, server, "deploy", "agent1", body)
				if err != nil {
					t.Error(err)
				}
				if ok {
					mu.Lock()
					spent++
					mu.Unlock()
				}
			}()
		}
		close(start)
		wg.Wait()
		if spent != 1 {
			t.Fatalf("round %d: one approval was spent %d times", round, spent)
		}
	}
}
