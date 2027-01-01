//go:build linux

package access

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"github.com/openidx/openidx/internal/access/sshgate/sshgatetest"
	"github.com/openidx/openidx/internal/vault"
)

// The SSH command rules end to end, on the migrated schema, through the real
// handlers: a target running a real bash on a pty, reached from the browser
// terminal and, as guacd reaches it, through the gate. Each test shows what
// ran on the target and what did not.

type commandFixture struct {
	*externalPamFixture
	target *sshgatetest.Target
	secret string
}

func newCommandFixture(t *testing.T) *commandFixture {
	t.Helper()
	f := &commandFixture{externalPamFixture: newExternalPamFixture(t), target: sshgatetest.StartTarget(t)}
	f.svc.config.PAMSSHRequireHostKey = true
	ring, err := vault.KeyringFromConfig(vault.KeyConfig{
		KEK: base64.StdEncoding.EncodeToString([]byte("ssh-command-test-kek-0123456789a")),
	})
	if err != nil {
		t.Fatalf("vault keyring: %v", err)
	}
	vaultSvc, err := vault.NewService(f.db, ring, nil, time.Minute, zap.NewNop())
	if err != nil {
		t.Fatalf("vault service: %v", err)
	}
	f.svc.SetVaultService(vaultSvc)
	s, err := vaultSvc.Store(f.octx(), vault.StoreInput{Name: "target-" + f.suffix, Type: "password",
		Value: []byte(sshgatetest.Password), CreatedBy: f.admin, OwnerID: f.admin})
	if err != nil {
		t.Fatalf("store the target's password: %v", err)
	}
	f.secret = s.ID
	old := sshApprovalPoll
	sshApprovalPoll = 30 * time.Millisecond
	t.Cleanup(func() { sshApprovalPoll = old })
	return f
}

// sshEntry is an entry whose target is the test target.
func (f *commandFixture) sshEntry(name string) string {
	f.t.Helper()
	host, port, err := net.SplitHostPort(f.target.Addr)
	if err != nil {
		f.t.Fatal(err)
	}
	p, _ := strconv.Atoi(port)
	settings, _ := json.Marshal(map[string]string{"ssh_host_key": f.target.HostKey})
	id := f.entry(name, "ssh", "direct", p, string(settings))
	f.exec(`UPDATE pam_entries SET hostname = $1, vault_secret_id = $2, username = $3 WHERE id = $4`,
		host, f.secret, sshgatetest.User, id)
	return id
}

// gate starts the gate and tells the direct broker's guacd where it is.
func (f *commandFixture) gate() {
	f.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatal(err)
	}
	f.svc.config.PAMSSHGateAdvertisedAddr = ln.Addr().String()
	f.svc.config.AccessSessionSecret = "a session secret for the test gate"
	if err := f.svc.serveSSHGate(ln); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(f.svc.StopSSHGate)
}

// rule writes a rule through the API.
func (f *commandFixture) rule(body map[string]interface{}) string {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	code, out := f.api(f.admin, http.MethodPost, "/pam/command-rules", string(raw))
	id, _ := out["id"].(string)
	if code != http.StatusCreated || id == "" {
		f.t.Fatalf("create rule %s: %d %v", raw, code, out)
	}
	f.t.Cleanup(func() { f.exec(`DELETE FROM ssh_command_rules WHERE id = $1`, id) })
	return id
}

func (f *commandFixture) commandRouter(userID string, roles ...string) *gin.Engine {
	r := f.router(userID, roles...)
	r.GET("/pam/command-rules", f.svc.handleListSSHCommandRules)
	r.POST("/pam/command-rules", f.svc.handleCreateSSHCommandRule)
	r.POST("/pam/command-rules/test", f.svc.handleTestSSHCommandRules)
	r.PUT("/pam/command-rules/:id", f.svc.handleUpdateSSHCommandRule)
	r.DELETE("/pam/command-rules/:id", f.svc.handleDeleteSSHCommandRule)
	r.GET("/pam/command-approvals", f.svc.handleListSSHCommandApprovals)
	r.POST("/pam/command-approvals/:id/approve", f.svc.handleApproveSSHCommand)
	r.POST("/pam/command-approvals/:id/deny", f.svc.handleDenySSHCommand)
	r.GET("/pam/sponsored/command-approvals", f.svc.handleListSponsoredSSHCommandApprovals)
	r.POST("/pam/sponsored/command-approvals/:id/approve", f.svc.handleSponsorApproveSSHCommand)
	r.POST("/pam/sponsored/command-approvals/:id/deny", f.svc.handleSponsorDenySSHCommand)
	return r
}

func (f *commandFixture) api(userID, method, path, body string) (int, map[string]interface{}) {
	f.t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	f.commandRouter(userID, "admin").ServeHTTP(w, req)
	out := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// pending waits for the held command and returns its approval.
func (f *commandFixture) pending(line string) string {
	f.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		_, out := f.api(f.admin, http.MethodGet, "/pam/command-approvals", "")
		list, _ := out["approvals"].([]interface{})
		for _, a := range list {
			if m, _ := a.(map[string]interface{}); m["command"] == line {
				return m["id"].(string)
			}
		}
	}
	f.t.Fatalf("no approval is pending for %q", line)
	return ""
}

func (f *commandFixture) onTarget(name string) bool {
	_, err := os.Stat(filepath.Join(f.target.Dir, name))
	return err == nil
}

type terminalClient struct {
	screen *sshgatetest.Screen
	send   func(string)
}

// run types a permitted line and waits until the shell has run it.
func (c *terminalClient) run(t *testing.T, line, marker string) {
	t.Helper()
	c.send(line + " && echo " + marker + "-$((1+1))\r")
	c.screen.Expect(t, marker+"-2")
	c.screen.Expect(t, sshgatetest.Prompt)
}

// gatedShell launches entryID and opens the session as guacd would: the
// connection the broker was given, its login and its pinned host key.
func (f *commandFixture) gatedShell(userID, entryID string) (*terminalClient, *ssh.Client, map[string]interface{}) {
	f.t.Helper()
	code, body := f.call(userID, http.MethodPost, "/pam/entries/"+entryID+"/connect", "{}")
	if code != http.StatusOK {
		f.t.Fatalf("connect: %d %v", code, body)
	}
	connID, _ := body["connection_id"].(string)
	f.broker.mu.Lock()
	conn := *f.broker.conns[connID]
	f.broker.mu.Unlock()
	if !strings.Contains(conn.Name, "-g-"+userID) {
		f.t.Fatalf("a session under rules uses the shared connection %q", conn.Name)
	}
	addr := net.JoinHostPort(conn.Params["hostname"], conn.Params["port"])
	if addr != f.svc.config.PAMSSHGateAdvertisedAddr {
		f.t.Fatalf("guacd was pointed at %s, not at the gate", addr)
	}
	for k, v := range conn.Params {
		if strings.Contains(v, sshgatetest.Password) || k == "private-key" {
			f.t.Fatalf("the vault credential reached the broker in %q", k)
		}
	}
	_, _, hostKey, _, _, err := ssh.ParseKnownHosts([]byte(conn.Params["host-key"]))
	if err != nil {
		f.t.Fatalf("the host-key parameter: %v", err)
	}
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: conn.Params["username"],
		Auth:            []ssh.AuthMethod{ssh.Password(conn.Params["password"])},
		HostKeyCallback: ssh.FixedHostKey(hostKey), Timeout: 5 * time.Second})
	if err != nil {
		f.t.Fatalf("dial the gate: %v", err)
	}
	f.t.Cleanup(func() { _ = client.Close() })
	session, err := client.NewSession()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := session.RequestPty("xterm", 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		f.t.Fatal(err)
	}
	screen := &sshgatetest.Screen{}
	session.Stdout = screen
	in, err := session.StdinPipe()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := session.Shell(); err != nil {
		f.t.Fatalf("shell through the gate: %v", err)
	}
	screen.Expect(f.t, sshgatetest.Prompt)
	return &terminalClient{screen: screen, send: func(s string) { _, _ = io.WriteString(in, s) }}, client, body
}

// browserShell opens entryID in the browser terminal.
func (f *commandFixture) browserShell(userID, entryID string) *terminalClient {
	f.t.Helper()
	srv := httptest.NewServer(f.router(userID))
	f.t.Cleanup(srv.Close)
	ws, resp, err := websocket.DefaultDialer.Dial(
		"ws"+strings.TrimPrefix(srv.URL, "http")+"/pam/entries/"+entryID+"/ws?proto=ssh", nil)
	if err != nil {
		status := ""
		if resp != nil {
			status = resp.Status
		}
		f.t.Fatalf("open the browser terminal: %v %s", err, status)
	}
	f.t.Cleanup(func() { _ = ws.Close() })
	screen := &sshgatetest.Screen{}
	go func() {
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			_, _ = screen.Write(data)
		}
	}()
	screen.Expect(f.t, sshgatetest.Prompt)
	return &terminalClient{screen: screen, send: func(s string) {
		if err := ws.WriteJSON(wsClientMessage{Type: "data", Data: s}); err != nil {
			f.t.Errorf("send: %v", err)
		}
	}}
}

// exerciseCommandRules is the same walk over either path: a blocked command,
// an alert, an approval granted and one refused.
func exerciseCommandRules(t *testing.T, f *commandFixture, c *terminalClient, entryID, tag string) {
	t.Helper()
	c.run(t, "touch "+tag+"-allowed", "one")
	for _, line := range []string{
		"touch " + tag + "-forbidden",
		`sudo touch ` + tag + `-forbidden`,
		`true; to''uch ` + tag + `-forbidden`,
		"sh -c 'touch " + tag + "-forbidden'",
	} {
		c.send(line + "\r")
		c.screen.Expect(t, "command blocked by the SSH command policy")
		c.screen.Expect(t, sshgatetest.Prompt)
	}
	c.run(t, "mkdir "+tag+"-alerted", "two")
	if !f.onTarget(tag+"-allowed") || !f.onTarget(tag+"-alerted") || f.onTarget(tag+"-forbidden") {
		t.Fatalf("on the target: allowed=%v alerted=%v forbidden=%v", f.onTarget(tag+"-allowed"),
			f.onTarget(tag+"-alerted"), f.onTarget(tag+"-forbidden"))
	}

	held := "cp /dev/null " + tag + "-approved"
	c.send(held + "\r")
	c.screen.Expect(t, "needs approval")
	id := f.pending(held)
	if f.onTarget(tag + "-approved") {
		t.Fatal("a held command ran before its approval")
	}
	requester := f.scalar(`SELECT requester_id::text FROM ssh_command_approvals WHERE id = $1`, id)
	if code, body := f.api(requester, http.MethodPost, "/pam/command-approvals/"+id+"/approve", ""); code != http.StatusForbidden {
		t.Fatalf("a requester approved their own command: %d %v", code, body)
	}
	if code, body := f.api(f.admin, http.MethodPost, "/pam/command-approvals/"+id+"/approve", ""); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, body)
	}
	c.screen.Expect(t, "approved")
	c.screen.Expect(t, sshgatetest.Prompt)
	c.run(t, "true", "three")
	if !f.onTarget(tag + "-approved") {
		t.Fatal("an approved command did not run")
	}

	held = "cp /dev/null " + tag + "-denied"
	c.send(held + "\r")
	c.screen.Expect(t, "needs approval")
	if code, body := f.api(f.admin, http.MethodPost, "/pam/command-approvals/"+f.pending(held)+"/deny", ""); code != http.StatusOK {
		t.Fatalf("deny: %d %v", code, body)
	}
	c.screen.Expect(t, "not approved")
	c.screen.Expect(t, sshgatetest.Prompt)
	c.run(t, "true", "four")
	if f.onTarget(tag + "-denied") {
		t.Fatal("a denied command ran")
	}

	for result, outcome := range map[string]string{"blocked": "failure", "alerted": "success", "approved": "success", "denied": "failure"} {
		if !f.audit.has("pam.command_policy", outcome, map[string]interface{}{"result": result, "entry_id": entryID}) {
			t.Errorf("no audit event for a %s command", result)
		}
	}
}

func (f *commandFixture) threeRules(entryID string) {
	for _, r := range []map[string]interface{}{
		{"name": "no touching", "match_type": "regex", "pattern": `^touch\b.*forbidden`, "action": "block"},
		{"name": "watch mkdir", "match_type": "prefix", "pattern": "mkdir", "action": "alert"},
		{"name": "copies", "match_type": "prefix", "pattern": "cp", "action": "require_approval"},
	} {
		r["scope_type"], r["scope_value"] = "entry", entryID
		f.rule(r)
	}
}

func TestCommandRulesInTheBrowserTerminal(t *testing.T) {
	f := newCommandFixture(t)
	entry := f.sshEntry("cmd-ws")
	f.threeRules(entry)
	exerciseCommandRules(t, f, f.browserShell(f.operator, entry), entry, "ws")

	// An entry no rule applies to is not filtered.
	free := f.sshEntry("cmd-ws-free")
	c := f.browserShell(f.operator, free)
	c.run(t, "touch free-forbidden", "free")
	if !f.onTarget("free-forbidden") {
		t.Error("a rule scoped to another entry was applied")
	}
}

func TestCommandRulesThroughTheGate(t *testing.T) {
	f := newCommandFixture(t)
	f.gate()
	entry := f.sshEntry("cmd-gate")
	f.threeRules(entry)
	c, client, body := f.gatedShell(f.operator, entry)
	exerciseCommandRules(t, f, c, entry, "gate")

	// The login opened this one connection.
	var params map[string]string
	f.broker.mu.Lock()
	params = f.broker.conns[body["connection_id"].(string)].Params
	f.broker.mu.Unlock()
	cfg := &ssh.ClientConfig{User: params["username"], Auth: []ssh.AuthMethod{ssh.Password(params["password"])},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second} //nolint:gosec // test
	if again, err := ssh.Dial("tcp", f.svc.config.PAMSSHGateAdvertisedAddr, cfg); err == nil {
		again.Close()
		t.Error("a spent gate login opened a second connection")
	}

	// Ending the session ends the connection through the gate, within one
	// reading of its row.
	second, secondClient, secondBody := f.gatedShell(f.operator, entry)
	second.run(t, "true", "second")
	f.exec(`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW() WHERE id = $1`, secondBody["session_id"])
	closed := make(chan struct{})
	go func() { _ = secondClient.Wait(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(pamTerminalWatchInterval + 5*time.Second):
		t.Error("an ended session stayed connected through the gate")
	}
	_ = client

	// And a login whose session was ended before guacd used it opens nothing.
	_, out := f.call(f.operator, http.MethodPost, "/pam/entries/"+entry+"/connect", "{}")
	f.exec(`UPDATE pam_entry_sessions SET status = 'ended' WHERE id = $1`, out["session_id"])
	f.broker.mu.Lock()
	params = f.broker.conns[out["connection_id"].(string)].Params
	f.broker.mu.Unlock()
	cfg.User, cfg.Auth = params["username"], []ssh.AuthMethod{ssh.Password(params["password"])}
	if late, err := ssh.Dial("tcp", f.svc.config.PAMSSHGateAdvertisedAddr, cfg); err == nil {
		defer late.Close()
		if s, err := late.NewSession(); err == nil {
			s.Close()
			t.Error("a session opened through the gate after it had been ended")
		}
	}
}

// A command that is held and not decided in time is refused, and an external
// user's matches reach their sponsor, who alone approves their commands.
func TestAHeldCommandOfAnExternalUser(t *testing.T) {
	f := newCommandFixture(t)
	f.gate()
	entry := f.sshEntry("cmd-vendor")
	f.overlay()
	f.onOverlay(entry)
	f.svc.config.PAMSSHGateZitiAdvertisedAddr = f.svc.config.PAMSSHGateAdvertisedAddr
	f.threeRules(entry)
	f.approval(entry)
	c, _, _ := f.gatedShell(f.external, entry)
	other := f.scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		f.org, "cmd-other-"+f.suffix)

	c.send("cp /dev/null vendor-file\r")
	c.screen.Expect(t, "needs approval")
	id := f.pending("cp /dev/null vendor-file")
	if code, body := f.api(other, http.MethodPost, "/pam/command-approvals/"+id+"/approve", ""); code != http.StatusForbidden {
		t.Fatalf("an administrator who is not the sponsor approved: %d %v", code, body)
	}
	if code, body := f.api(other, http.MethodPost, "/pam/sponsored/command-approvals/"+id+"/approve", ""); code != http.StatusNotFound {
		t.Fatalf("someone who is not the sponsor approved on the sponsor's route: %d %v", code, body)
	}
	if code, body := f.api(f.admin, http.MethodPost, "/pam/sponsored/command-approvals/"+id+"/approve", ""); code != http.StatusOK {
		t.Fatalf("the sponsor approves: %d %v", code, body)
	}
	c.screen.Expect(t, "approved")
	c.screen.Expect(t, sshgatetest.Prompt)
	c.run(t, "true", "approved-by-sponsor")
	if !f.onTarget("vendor-file") {
		t.Fatal("the command the sponsor approved did not run")
	}
	if n := f.scalar(`SELECT count(*)::text FROM notifications WHERE user_id = $1
		AND metadata->>'kind' = 'ssh_command_approval'`, f.admin); n == "0" {
		t.Error("the sponsor was not told that a command waits")
	}

	c.send("touch vendor-forbidden\r")
	c.screen.Expect(t, "command blocked")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		n := f.scalar(`SELECT count(*)::text FROM notifications WHERE user_id = $1
			AND metadata->>'kind' = 'ssh_command_matched' AND body LIKE '%vendor-forbidden%'`, f.admin)
		if n != "0" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the sponsor was not told of the blocked command")
		}
	}

	f.svc.config.PAMSSHApprovalTimeoutSeconds = 1
	c.send("cp /dev/null late-file\r")
	c.screen.Expect(t, "needs approval")
	c.screen.Expect(t, "not approved")
	c.screen.Expect(t, sshgatetest.Prompt)
	c.run(t, "true", "after-timeout")
	if f.onTarget("late-file") {
		t.Fatal("a command nobody approved in time ran")
	}
	if got := f.scalar(`SELECT status FROM ssh_command_approvals WHERE command = 'cp /dev/null late-file' AND org_id = $1`, f.org); got != "expired" {
		t.Errorf("the undecided request is %s, want expired", got)
	}
}

// Where the gate cannot serve a launch of an entry with rules, there is no
// session; an entry without rules launches as before.
func TestALaunchThatCannotBeEnforcedIsRefused(t *testing.T) {
	f := newCommandFixture(t)
	ruled, free := f.sshEntry("ruled"), f.sshEntry("unruled")
	f.threeRules(ruled)
	connect := func(entryID string) (int, map[string]interface{}) {
		return f.call(f.operator, http.MethodPost, "/pam/entries/"+entryID+"/connect", "{}")
	}
	refused := func(why string) {
		t.Helper()
		code, body := connect(ruled)
		if code != http.StatusServiceUnavailable || body["code"] != "command_rules_unenforceable" || body["connect_url"] != nil {
			t.Fatalf("%s: %d %v, want a refusal", why, code, body)
		}
	}
	refused("no gate")
	code, body := connect(free)
	if code != http.StatusOK {
		t.Fatalf("an entry without rules: %d %v", code, body)
	}
	shared := body["connection_id"].(string)

	f.gate()
	f.svc.guacamoleClient.perUserIdentities = false
	refused("shared broker identity")
	f.svc.guacamoleClient.perUserIdentities = true

	f.broker.mu.Lock()
	f.broker.failAccounts = true
	f.broker.mu.Unlock()
	f.exec(`DELETE FROM guacamole_users WHERE org_id = $1`, f.org)
	refused("the per-user identity fails")
	f.broker.mu.Lock()
	f.broker.failAccounts = false
	// The rows went, so their accounts go too: one the broker has and OpenIDX
	// has no record of is not adopted.
	f.broker.accounts, f.broker.passwords = map[string]bool{}, map[string]string{}
	f.broker.mu.Unlock()

	f.exec(`UPDATE pam_entries SET reach_mode = 'ziti' WHERE id = $1`, ruled)
	f.interceptPort(ruled)
	refused("an overlay entry with no gate address for that broker")
	f.exec(`UPDATE pam_entries SET reach_mode = 'direct', settings = '{}' WHERE id = $1`, ruled)
	refused("no pinned host key where one is required")

	if code, body := connect(free); code != http.StatusOK || body["connection_id"] != shared {
		t.Errorf("an entry without rules, with the gate on: %d %v", code, body)
	}
	f.broker.mu.Lock()
	params := f.broker.conns[shared].Params
	f.broker.mu.Unlock()
	if params["password"] != sshgatetest.Password {
		t.Error("an entry without rules no longer gets its credential from the broker")
	}
}

func TestCommandRuleScopes(t *testing.T) {
	f := newCommandFixture(t)
	entry, other := f.sshEntry("scoped"), f.sshEntry("unscoped")
	parent := f.scalar(`INSERT INTO pam_folders (org_id, name) VALUES ($1, $2) RETURNING id::text`, f.org, "p-"+f.suffix)
	child := f.scalar(`INSERT INTO pam_folders (org_id, parent_id, name) VALUES ($1, $2, $3) RETURNING id::text`, f.org, parent, "c-"+f.suffix)
	f.exec(`UPDATE pam_entries SET folder_id = $1, tags = '{prod}' WHERE id = $2`, child, entry)
	group := f.scalar(`INSERT INTO groups (org_id, name) VALUES ($1, $2) RETURNING id::text`, f.org, "g-"+f.suffix)

	names := func(entryID, userID string, roles ...string) string {
		t.Helper()
		rules, err := f.svc.sshCommandRules(f.octx(), f.org, entryID, userID, roles)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rules {
			out = append(out, r.Name)
		}
		return strings.Join(out, ",")
	}
	for i, r := range []map[string]interface{}{
		{"name": "folder", "scope_type": "folder", "scope_value": parent},
		{"name": "tag", "scope_type": "tag", "scope_value": "prod"},
		{"name": "role", "subject_type": "role", "subject_value": "user"},
		{"name": "group", "subject_type": "group", "subject_value": group},
		{"name": "off", "enabled": false},
	} {
		if r["name"] == "role" {
			f.exec(`INSERT INTO roles (org_id, name) VALUES ($1, 'user') ON CONFLICT DO NOTHING`, f.org)
		}
		r["match_type"], r["pattern"], r["action"], r["priority"] = "prefix", "x", "block", i
		f.rule(r)
	}
	if got := names(entry, f.operator); got != "folder,tag" {
		t.Errorf("an entry in the folder's subfolder with the tag: %q", got)
	}
	if got := names(other, f.operator); got != "" {
		t.Errorf("an entry outside: %q", got)
	}
	f.exec(`INSERT INTO group_memberships (org_id, group_id, user_id) VALUES ($1, $2, $3)`, f.org, group, f.operator)
	if got := names(other, f.operator, "user"); got != "role,group" {
		t.Errorf("a user with the role and in the group: %q", got)
	}

	// An id written in capitals is the same id, in the rule and in the request.
	f.rule(map[string]interface{}{"name": "entry", "scope_type": "entry", "scope_value": strings.ToUpper(other),
		"match_type": "prefix", "pattern": "x", "action": "block", "priority": 9})
	if got := names(strings.ToUpper(other), f.operator); got != "group,entry" {
		t.Errorf("a rule on one entry: %q", got)
	}

	// Another organization reads none of them. (Every query names its
	// organization; row-level security is under that, and is shown by the
	// suites that connect as a role it applies to.)
	rules, err := f.svc.sshRulesFor(f.octx(), "00000000-0000-0000-0000-0000000000ff", entry, []string{"user"}, []string{group})
	if err != nil || len(rules) != 0 {
		t.Errorf("another organization reads %d rules (%v)", len(rules), err)
	}
}

func TestTheCommandRulesAPI(t *testing.T) {
	f := newCommandFixture(t)
	id := f.rule(map[string]interface{}{"name": "no rm", "match_type": "regex", "pattern": `^rm\b`, "action": "block"})

	for name, body := range map[string]string{
		"no name":           `{"match_type":"prefix","pattern":"rm","action":"block"}`,
		"bad regex":         `{"name":"n","match_type":"regex","pattern":"(","action":"block"}`,
		"unknown action":    `{"name":"n","match_type":"prefix","pattern":"rm","action":"ignore"}`,
		"unknown scope":     `{"name":"n","match_type":"prefix","pattern":"rm","action":"block","scope_type":"host"}`,
		"no such entry":     `{"name":"n","match_type":"prefix","pattern":"rm","action":"block","scope_type":"entry","scope_value":"00000000-0000-0000-0000-0000000000aa"}`,
		"no such role":      `{"name":"n","match_type":"prefix","pattern":"rm","action":"block","subject_type":"role","subject_value":"nobody-has-this"}`,
		"no such group":     `{"name":"n","match_type":"prefix","pattern":"rm","action":"block","subject_type":"group","subject_value":"00000000-0000-0000-0000-0000000000aa"}`,
		"negative priority": `{"name":"n","match_type":"prefix","pattern":"rm","action":"block","priority":-1}`,
	} {
		if code, out := f.api(f.admin, http.MethodPost, "/pam/command-rules", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %v, want 400", name, code, out)
		}
	}

	test := func(command string) map[string]interface{} {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"command": command})
		code, out := f.api(f.admin, http.MethodPost, "/pam/command-rules/test", string(raw))
		if code != http.StatusOK {
			t.Fatalf("test %q: %d %v", command, code, out)
		}
		return out
	}
	if out := test("sudo rm -rf x"); out["action"] != "block" || out["rule_id"] != id {
		t.Errorf("test says %v", out)
	}
	if out := test("ls"); out["action"] != "" {
		t.Errorf("test says %v", out)
	}

	code, out := f.api(f.admin, http.MethodPut, "/pam/command-rules/"+id,
		`{"name":"no rm","match_type":"regex","pattern":"^rm\\b","action":"alert","enabled":true}`)
	if code != http.StatusOK || out["action"] != "alert" {
		t.Errorf("update: %d %v", code, out)
	}
	if out := test("rm x"); out["action"] != "alert" {
		t.Errorf("after the update: %v", out)
	}
	if code, out := f.api(f.admin, http.MethodGet, "/pam/command-rules", ""); code != http.StatusOK ||
		out["enforced_on"].(map[string]interface{})["guacamole"] != false {
		t.Errorf("list: %d %v", code, out)
	}
	// Another organization's rule and held command are not there.
	org := f.scalar(`INSERT INTO organizations (name, slug) VALUES ($1::text, $1::text) RETURNING id::text`, "cmd-org-"+f.suffix)
	t.Cleanup(func() { f.exec(`DELETE FROM organizations WHERE id = $1`, org) })
	theirs := f.scalar(`INSERT INTO ssh_command_rules (org_id, name, match_type, pattern, action)
		VALUES ($1, 'theirs', 'prefix', 'x', 'block') RETURNING id::text`, org)
	held := f.scalar(`INSERT INTO ssh_command_approvals (org_id, session_id, entry_id, requester_id, command, expires_at)
		VALUES ($1, gen_random_uuid(), gen_random_uuid(), gen_random_uuid(), 'x', NOW() + INTERVAL '1 hour') RETURNING id::text`, org)
	for _, r := range [][3]string{
		{http.MethodPut, "/pam/command-rules/" + theirs, `{"name":"n","match_type":"prefix","pattern":"rm","action":"allow"}`},
		{http.MethodDelete, "/pam/command-rules/" + theirs, ""},
		{http.MethodPost, "/pam/command-approvals/" + held + "/approve", ""},
		{http.MethodPost, "/pam/command-approvals/" + held + "/deny", ""},
	} {
		if code, out := f.api(f.admin, r[0], r[1], r[2]); code != http.StatusNotFound {
			t.Errorf("%s %s of another organization: %d %v, want 404", r[0], r[1], code, out)
		}
	}
	if code, _ := f.api(f.admin, http.MethodDelete, "/pam/command-rules/"+id, ""); code != http.StatusOK {
		t.Errorf("delete: %d", code)
	}
	if code, _ := f.api(f.admin, http.MethodDelete, "/pam/command-rules/"+id, ""); code != http.StatusNotFound {
		t.Errorf("delete again: %d, want 404", code)
	}
}
