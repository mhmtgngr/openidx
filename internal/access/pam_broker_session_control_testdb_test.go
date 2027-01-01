package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// otherOrg makes a second organization with a user in it.
func (f *externalPamFixture) otherOrg() (org, user string) {
	f.t.Helper()
	org = uuid.NewString()
	f.exec(`INSERT INTO organizations (id, name, slug) VALUES ($1, $2, $2)`, org, "other-"+f.suffix)
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: org})
	if err := f.db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		org, "other-admin-"+f.suffix).Scan(&user); err != nil {
		f.t.Fatalf("other org user: %v", err)
	}
	return org, user
}

// liveRow records an active session of user on the broker connection conn, on
// a new entry of org with the given reach.
func (f *externalPamFixture) liveRow(org, user, reach, conn, guacUser string) string {
	f.t.Helper()
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: org})
	var entry, row string
	if err := f.db.Pool.QueryRow(ctx, `
		INSERT INTO pam_entries (org_id, name, entry_type, hostname, port, reach_mode, ziti_intercept_port)
		VALUES ($1, 'live-' || gen_random_uuid(), 'ssh', 'target.example.test', 22, $2::text,
		        CASE WHEN $2::text = 'ziti' THEN (SELECT COALESCE(MAX(ziti_intercept_port), 13999) + 1 FROM pam_entries) END)
		RETURNING id::text`, org, reach).Scan(&entry); err != nil {
		f.t.Fatalf("entry: %v", err)
	}
	if err := f.db.Pool.QueryRow(ctx, `
		INSERT INTO pam_entry_sessions (org_id, entry_id, user_id, protocol, guac_connection_id, guac_username)
		VALUES ($1, $2, $3, 'ssh', NULLIF($4,''), NULLIF($5,'')) RETURNING id::text`,
		org, entry, user, conn, guacUser).Scan(&row); err != nil {
		f.t.Fatalf("session: %v", err)
	}
	return row
}

func (f *externalPamFixture) rowStatus(id string) string {
	f.t.Helper()
	var v string
	if err := f.db.Pool.QueryRow(orgctx.WithBypassRLS(context.Background()),
		`SELECT status FROM pam_entry_sessions WHERE id = $1`, id).Scan(&v); err != nil {
		f.t.Fatalf("status: %v", err)
	}
	return v
}

// The live-session endpoints act only on connections OpenIDX's records give to
// the caller's organization, on the broker the connection is on: the two
// brokers number their connections independently. An unrecorded connection is
// an install administrator's alone.
func TestLiveGuacSessionsStayInTheirOrganization(t *testing.T) {
	f := newExternalPamFixture(t)
	orgB, adminB := f.otherOrg()
	direct := newFakeGuacBroker(t, map[string]string{"a-7": "7", "stray": "99"})
	overlay := newFakeGuacBroker(t, map[string]string{"b-7": "7"})
	f.svc.guacamoleClient, f.svc.guacamoleZitiClient = direct.client(), overlay.client()
	f.liveRow(f.org, f.operator, "direct", "7", "")
	f.liveRow(orgB, adminB, "ziti", "7", "")

	call := func(org, user, method, path string) (int, string) {
		t.Helper()
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: org}))
			c.Set("user_id", user)
			c.Set("org_id", org)
			c.Set("roles", []string{"admin"})
		})
		r.GET("/guacamole/sessions", f.svc.handleListActiveGuacSessions)
		r.POST("/guacamole/sessions/:id/terminate", f.svc.handleTerminateGuacSession)
		r.POST("/guacamole/sessions/:id/share", f.svc.handleShareGuacSession)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(`{}`)))
		return w.Code, w.Body.String()
	}
	listed := func(org, user string) string {
		t.Helper()
		code, body := call(org, user, http.MethodGet, "/guacamole/sessions")
		if code != http.StatusOK {
			t.Fatalf("list: %d %s", code, body)
		}
		var ids []string
		for _, id := range []string{"a-7", "b-7", "stray"} {
			if strings.Contains(body, `"`+id+`"`) {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		return strings.Join(ids, ",")
	}

	if got := listed(orgB, adminB); got != "b-7" {
		t.Errorf("another organization's administrator sees %q, want b-7 only", got)
	}
	if got := listed(f.org, f.admin); got != "a-7,stray" {
		t.Errorf("the install administrator sees %q, want their own and the unrecorded one", got)
	}
	for _, path := range []string{"/guacamole/sessions/a-7/share", "/guacamole/sessions/a-7/terminate",
		"/guacamole/sessions/stray/share", "/guacamole/sessions/stray/terminate"} {
		if code, body := call(orgB, adminB, http.MethodPost, path); code != http.StatusNotFound {
			t.Errorf("another organization's administrator, %s: %d %s, want 404", path, code, body)
		}
	}
	if len(direct.shared)+len(direct.terminated) != 0 {
		t.Errorf("the broker was asked to share %v and end %v", direct.shared, direct.terminated)
	}
	if code, body := call(orgB, adminB, http.MethodPost, "/guacamole/sessions/b-7/share"); code != http.StatusOK {
		t.Errorf("sharing one's own: %d %s", code, body)
	}
	if code, body := call(orgB, adminB, http.MethodPost, "/guacamole/sessions/b-7/terminate"); code != http.StatusOK || len(overlay.terminated) != 1 {
		t.Errorf("ending one's own: %d %s, ended %v", code, body, overlay.terminated)
	}
}

// With per-user broker identities on, a launch carries the user's own account
// or does not happen, and that account is one made for the user.
func TestPerUserBrokerIdentityNeverFallsBackToTheSharedToken(t *testing.T) {
	f := newExternalPamFixture(t)
	entry := f.entry("peruser", "ssh", "direct", 22, `{}`)
	connect := func() (int, map[string]interface{}) {
		return f.call(f.operator, http.MethodPost, "/pam/entries/"+entry+"/connect", "{}")
	}
	own := guacAccountName("guacamole", f.operator)
	rowName := func() string {
		return f.scalar(`SELECT COALESCE((SELECT guac_username FROM guacamole_users WHERE user_id = $1 AND broker = 'guacamole'), '')`, f.operator)
	}
	sessions := func() string {
		return f.scalar(`SELECT count(*)::text FROM pam_entry_sessions WHERE entry_id = $1`, entry)
	}
	refused := func(why string) {
		t.Helper()
		code, body := connect()
		if code != http.StatusServiceUnavailable || body["code"] != "broker_identity_unavailable" || body["connect_url"] != nil {
			t.Errorf("%s: %d %v, want 503 broker_identity_unavailable and no URL", why, code, body)
		}
		if !f.audit.has("pam.launch_denied", "failure", map[string]interface{}{"code": "broker_identity_unavailable"}) {
			t.Errorf("%s: the refusal was not audited", why)
		}
		if n := sessions(); n != "0" {
			t.Errorf("%s: %s session rows left behind", why, n)
		}
		if len(f.broker.permissions) != 0 {
			t.Errorf("%s: grants left behind: %v", why, f.broker.permissions)
		}
	}

	f.broker.failAccounts = true
	refused("the broker cannot manage accounts")
	if rowName() != "" {
		t.Errorf("a mapping was stored for an account that was never made: %q", rowName())
	}
	f.broker.failAccounts = false

	// An account of the user's name that OpenIDX never recorded is not adopted.
	f.broker.accounts[own], f.broker.passwords[own] = true, "someone-elses"
	refused("an unrecorded account of the same name")
	if rowName() != "" || f.broker.passwords[own] != "someone-elses" {
		t.Errorf("the unrecorded account was taken over (row %q)", rowName())
	}
	delete(f.broker.accounts, own)
	delete(f.broker.passwords, own)

	// An email naming the broker's administrator chooses nothing.
	f.broker.accounts["guacadmin"], f.broker.passwords["guacadmin"] = true, "guacadmin"
	f.exec(`UPDATE users SET email = 'guacadmin' WHERE id = $1`, f.operator)
	healthy := func(why string) {
		t.Helper()
		code, body := connect()
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v, want 200", why, code, body)
		}
		if got := rowName(); got != own {
			t.Errorf("%s: the broker account is %q, want %q", why, got, own)
		}
		if len(f.broker.permissions["guacadmin"]) != 0 {
			t.Errorf("%s: the administrator account was granted the connection", why)
		}
	}
	healthy("an email that is the administrator's name")

	// A stored mapping to the administrator is moved off it.
	poison := func(name string) {
		f.exec(`UPDATE guacamole_users SET guac_username = $2, guac_password_enc = 'stale' WHERE user_id = $1`, f.operator, name)
		delete(f.broker.accounts, own)
		delete(f.broker.passwords, own)
		f.broker.permissions = map[string][]string{}
	}
	poison("guacadmin")
	healthy("a row naming the administrator")
	// So is one whose password no longer signs in.
	f.broker.accounts["taken@example.test"], f.broker.passwords["taken@example.test"] = true, "theirs"
	poison("taken@example.test")
	healthy("a row whose password is refused")
	if len(f.broker.permissions["taken@example.test"]) != 0 || f.broker.passwords["taken@example.test"] != "theirs" {
		t.Error("the other account was granted or changed")
	}
	// The user's own account whose password drifted is given it back.
	f.broker.passwords[own] = "drifted"
	healthy("the user's own account with a drifted password")

	// Concurrent first launches all come up on the one account.
	f.exec(`DELETE FROM guacamole_users WHERE user_id = $1`, f.operator)
	delete(f.broker.accounts, own)
	delete(f.broker.passwords, own)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name, pw, err := f.svc.usableGuacUser(f.octx(), f.svc.guacamoleClient, f.org, f.operator, "")
			f.broker.mu.Lock()
			defer f.broker.mu.Unlock()
			if err != nil || name != own || f.broker.passwords[own] != pw {
				t.Errorf("concurrent first launch: %q %v", name, err)
			}
		}()
	}
	wg.Wait()
}

// An account name reaches the admin API as one path segment.
func TestGuacAccountNamesArePathEscaped(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.EscapedPath())
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	gc := &GuacamoleClient{baseURL: srv.URL, dataSource: "postgresql", httpClient: testResilient(srv.Client()), logger: zap.NewNop()}
	if err := gc.revokeConnectionRead(context.Background(), "a/../b?c", "1"); err != nil {
		t.Fatal(err)
	}
	if want := "/api/session/data/postgresql/users/a%2F..%2Fb%3Fc/permissions"; len(paths) != 1 || paths[0] != want {
		t.Errorf("the broker was asked %v, want %s", paths, want)
	}
}

// Ending a session cuts it on the broker, and only then is it marked ended.
func TestEndingAPamSessionCutsItFirst(t *testing.T) {
	f := newExternalPamFixture(t)
	end := func(user, row string, roles ...string) (int, map[string]interface{}) {
		t.Helper()
		r := f.router(user, roles...)
		r.POST("/pam/sessions/:id/end", f.svc.handlePamEndSession)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/pam/sessions/"+row+"/end", nil))
		return w.Code, map[string]interface{}{"body": w.Body.String()}
	}

	// The user's own broker account.
	row := f.liveRow(f.org, f.operator, "direct", "41", "own-account")
	live := f.broker.serving("41", "own-account")
	f.broker.failTerminate = true
	if code, body := end(f.operator, row); code != http.StatusBadGateway || f.rowStatus(row) != "active" {
		t.Errorf("the broker refuses the cut: %d %v, row %s; want 502 and active", code, body, f.rowStatus(row))
	}
	f.broker.failTerminate = false
	if code, body := end(f.operator, row); code != http.StatusOK || f.rowStatus(row) != "ended" || f.broker.isServing(live) {
		t.Errorf("end: %d %v, row %s, served %v; want cut and ended", code, body, f.rowStatus(row), f.broker.isServing(live))
	}

	// The shared broker account: cutting one user's cuts everyone's.
	mine := f.liveRow(f.org, f.operator, "direct", "42", "")
	theirs := f.liveRow(f.org, f.admin, "direct", "42", "")
	a, b := f.broker.serving("42", "guacadmin"), f.broker.serving("42", "guacadmin")
	if code, body := end(f.operator, mine); code != http.StatusConflict || f.rowStatus(mine) != "active" || !f.broker.isServing(a) || !f.broker.isServing(b) {
		t.Errorf("a shared connection: %d %v, row %s; want 409 and nothing cut", code, body, f.rowStatus(mine))
	}
	f.svc.endPamSession(f.octx(), f.org, f.operator, mine) // the Windows app replace path
	if f.rowStatus(mine) != "active" {
		t.Error("replace marked a session ended that it could not cut")
	}
	if code, body := end(f.admin, theirs, "admin"); code != http.StatusOK || f.broker.isServing(a) || f.broker.isServing(b) {
		t.Errorf("an administrator ends it: %d %v", code, body)
	}
	f.svc.endPamSession(f.octx(), f.org, f.operator, mine)
	if f.rowStatus(mine) != "ended" {
		t.Errorf("replace, alone on the connection: row %s, want ended", f.rowStatus(mine))
	}
}

// The other paths that mark a session ended cut it, or take back the way in.
func TestSweepsDoNotMarkAServedSessionEnded(t *testing.T) {
	f := newExternalPamFixture(t)

	// The risk scorer cuts the connection's session, not a session named after
	// the connection.
	row := f.liveRow(f.org, f.operator, "direct", "51", "own-account")
	live := f.broker.serving("51", "own-account")
	f.exec(`UPDATE pam_entry_sessions SET started_at = NOW() - INTERVAL '30 days' WHERE id = $1`, row)
	scorer := NewPAMSessionRiskScorer(f.svc, time.Minute, "enforce", 1, zap.NewNop())
	f.broker.failTerminate = true
	scorer.scoreActiveSessions(orgctx.WithBypassRLS(context.Background()))
	if f.rowStatus(row) != "active" {
		t.Errorf("risk: a session the broker would not cut is %s", f.rowStatus(row))
	}
	f.broker.failTerminate = false
	scorer.scoreActiveSessions(orgctx.WithBypassRLS(context.Background()))
	if f.rowStatus(row) != "suspended" || f.broker.isServing(live) {
		t.Errorf("risk: row %s, served %v", f.rowStatus(row), f.broker.isServing(live))
	}

	// A session never opened is marked disconnected, and its account loses the
	// connection so the old URL cannot open it afterwards.
	var revoked []string
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch {
			revoked = append(revoked, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer front.Close()
	old := f.svc.guacamoleClient.baseURL
	f.svc.guacamoleClient.baseURL = front.URL
	stale := f.liveRow(f.org, f.operator, "direct", "52", "own-account")
	f.exec(`UPDATE pam_entry_sessions SET started_at = NOW() - INTERVAL '1 hour' WHERE id = $1`, stale)
	f.svc.reconcileDisconnectedPamSessions(orgctx.WithBypassRLS(context.Background()))
	if f.rowStatus(stale) != "ended" || len(revoked) != 1 {
		t.Errorf("disconnect: row %s, revokes %v", f.rowStatus(stale), revoked)
	}
	f.svc.guacamoleClient.baseURL = old

	// A route's recording row has no active-session id: its connection is cut.
	route := f.scalar(`INSERT INTO proxy_routes (org_id, name, from_url, to_url) VALUES ($1, $2::text, 'https://' || $2::text || '.example.test', 'ssh://target.example.test:22') RETURNING id::text`,
		f.org, "cut-"+f.suffix)
	conn := f.scalar(`INSERT INTO guacamole_connections (route_id, org_id, guacamole_connection_id, protocol, hostname, port)
		VALUES ($1, $2, '61', 'ssh', 'target.example.test', 22) RETURNING id::text`, route, f.org)
	guacRow := f.scalar(`INSERT INTO guacamole_sessions (org_id, connection_id, user_id, status, started_at)
		VALUES ($1, $2, $3, 'active', NOW() - INTERVAL '1 hour') RETURNING id::text`, f.org, conn, f.operator)
	served := f.broker.serving("61", "guacadmin")
	status := func() string { return f.scalar(`SELECT status FROM guacamole_sessions WHERE id = $1`, guacRow) }

	f.svc.guacamoleClient.perUserIdentities = false
	(&RemoteSupportHandler{db: f.db, logger: zap.NewNop(), guacamoleClient: f.svc.guacamoleClient}).
		detectEndedGuacSessions(orgctx.WithBypassRLS(context.Background()))
	if status() != "active" {
		t.Errorf("detect: a served session is %s", status())
	}
	f.broker.failTerminate = true
	noop := func(string, error) {}
	f.svc.terminateUserGuacSessions(f.octx(), f.org, f.operator, noop)
	if status() != "active" {
		t.Errorf("kill switch: the cut failed and the row is %s", status())
	}
	f.broker.failTerminate = false
	f.svc.terminateUserGuacSessions(f.octx(), f.org, f.operator, noop)
	if status() != "terminated" || f.broker.isServing(served) {
		t.Errorf("kill switch: row %s, served %v", status(), f.broker.isServing(served))
	}
}

// The browser terminal asks for the same fresh second factor as connect,
// before an approval is spent, and so does the ticket that opens it.
func TestTheBrowserTerminalNeedsAFreshFactor(t *testing.T) {
	f := newExternalPamFixture(t)
	f.svc.config.StepUpGate = "enforce"
	f.svc.config.StepUpMaxAge = 15 * time.Minute
	entry := f.entry("shell", "ssh", "direct", 22, `{}`)
	f.exec(`UPDATE pam_entries SET require_approval = true WHERE id = $1`, entry)
	approval := f.scalar(`INSERT INTO pam_entry_access_requests (org_id, entry_id, requester_id, status)
		VALUES ($1, $2, $3, 'approved') RETURNING id::text`, f.org, entry, f.operator)
	sid := uuid.NewString()
	f.exec(`INSERT INTO sessions (id, user_id, org_id, client_id, expires_at) VALUES ($1, $2, $3, 'openidx-console', NOW() + INTERVAL '1 day')`,
		sid, f.operator, f.org)
	call := func(method, path, body string) (int, string) {
		t.Helper()
		r := gin.New()
		r.Use(func(c *gin.Context) {
			c.Request = c.Request.WithContext(f.octx())
			c.Set("user_id", f.operator)
			c.Set("org_id", f.org)
			c.Set("session_id", sid)
		})
		r.GET("/pam/entries/:id/ws", f.svc.handlePamWSConnect)
		r.POST("/ws-tickets", f.svc.terminalTicketStepUp(), func(c *gin.Context) {
			var b struct{ Path string }
			if err := c.ShouldBindJSON(&b); err != nil {
				c.Status(http.StatusBadRequest)
				return
			}
			c.String(http.StatusOK, b.Path)
		})
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
		return w.Code, w.Body.String()
	}
	terminal := "/api/v1/access/pam/entries/" + entry + "/ws"

	if code, body := call(http.MethodGet, "/pam/entries/"+entry+"/ws", ""); code != http.StatusForbidden || !strings.Contains(body, "step_up_required") {
		t.Errorf("the terminal without a fresh factor: %d %s, want 403 step_up_required", code, body)
	}
	if got := f.scalar(`SELECT status FROM pam_entry_access_requests WHERE id = $1`, approval); got != "approved" {
		t.Errorf("the refusal left the approval %s", got)
	}
	if code, body := call(http.MethodPost, "/ws-tickets", `{"path":"`+terminal+`"}`); code != http.StatusForbidden || !strings.Contains(body, "step_up_required") {
		t.Errorf("a terminal ticket without a fresh factor: %d %s", code, body)
	}
	other := "/api/v1/access/remote-support/sessions/x/ws"
	if code, body := call(http.MethodPost, "/ws-tickets", `{"path":"`+other+`"}`); code != http.StatusOK || body != other {
		t.Errorf("another socket's ticket: %d %s", code, body)
	}
	f.exec(`UPDATE sessions SET mfa_verified_at = NOW() WHERE id = $1`, sid)
	if code, body := call(http.MethodPost, "/ws-tickets", `{"path":"`+terminal+`"}`); code != http.StatusOK || body != terminal {
		t.Errorf("a terminal ticket with a fresh factor: %d %s", code, body)
	}
	if code, body := call(http.MethodGet, "/pam/entries/"+entry+"/ws", ""); strings.Contains(body, "step_up_required") {
		t.Errorf("the terminal with a fresh factor: %d %s", code, body)
	}
}

// One approval, one launch, however many ask at once.
func TestAnApprovalIsSpentOnce(t *testing.T) {
	f := newExternalPamFixture(t)
	entry := f.entry("once", "ssh", "direct", 22, `{}`)
	for round := range 20 {
		f.exec(`INSERT INTO pam_entry_access_requests (org_id, entry_id, requester_id, status)
			VALUES ($1, $2, $3, 'approved')`, f.org, entry, f.operator)
		var wg sync.WaitGroup
		var mu sync.Mutex
		spent := 0
		start := make(chan struct{})
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				id, err := f.svc.checkAndConsumePamApproval(f.octx(), entry, f.operator)
				if err != nil {
					t.Error(err)
				}
				if id != "" {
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
