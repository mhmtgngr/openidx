//go:build linux

package sshgate

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"github.com/openidx/openidx/internal/access/sshgate/sshgatetest"
)

// testControl is rules in memory, with a scripted approver.
type testControl struct {
	mu      sync.Mutex
	policy  *Policy
	err     error
	matches []Match
	approve chan bool // what the approver answers; nil never answers
	asked   chan Match
}

func (c *testControl) Policy(context.Context) (*Policy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.policy, c.err
}

func (c *testControl) Approve(ctx context.Context, m Match) bool {
	c.asked <- m
	select {
	case ok := <-c.approve:
		return ok
	case <-ctx.Done():
		return false
	}
}

func (c *testControl) Report(m Match) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.matches = append(c.matches, m)
}

func (c *testControl) reported() []Match {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Match(nil), c.matches...)
}

type testBackend struct {
	tickets *MemoryTickets
	target  *sshgatetest.Target
	control *testControl
	sftp    bool
	done    chan struct{}
}

func (b *testBackend) Redeem(ctx context.Context, user, password string) (Ticket, error) {
	return b.tickets.Redeem(ctx, user, password)
}

func (b *testBackend) Open(context.Context, Ticket) (*Upstream, error) {
	client, err := ssh.Dial("tcp", b.target.Addr, &ssh.ClientConfig{
		User: sshgatetest.User, Auth: []ssh.AuthMethod{ssh.Password(sshgatetest.Password)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err != nil {
		return nil, err
	}
	return &Upstream{Client: client, Control: b.control, AllowSFTP: b.sftp, Done: b.done,
		Close: func() { _ = client.Close() }}, nil
}

type gateFixture struct {
	t       *testing.T
	addr    string
	backend *testBackend
	hostKey ssh.Signer
}

func newGate(t *testing.T, rules ...Rule) *gateFixture {
	t.Helper()
	policy, err := NewPolicy(rules)
	if err != nil {
		t.Fatal(err)
	}
	b := &testBackend{
		tickets: NewMemoryTickets(), target: sshgatetest.StartTarget(t), done: make(chan struct{}),
		control: &testControl{policy: policy, approve: make(chan bool), asked: make(chan Match, 4)},
	}
	key, err := HostKey([]byte("a secret every replica shares"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(b, key, zap.NewNop())
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return &gateFixture{t: t, addr: ln.Addr().String(), backend: b, hostKey: key}
}

func (f *gateFixture) login() (string, string) {
	f.t.Helper()
	user, pw, err := f.backend.tickets.Issue(context.Background(), Ticket{SessionID: "s"}, time.Minute)
	if err != nil {
		f.t.Fatal(err)
	}
	return user, pw
}

func (f *gateFixture) dial(user, pw string) (*ssh.Client, error) {
	return ssh.Dial("tcp", f.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback: ssh.FixedHostKey(f.hostKey.PublicKey()), Timeout: 5 * time.Second})
}

type shell struct {
	t      *testing.T
	in     io.Writer
	screen *sshgatetest.Screen
	dir    string
}

func (f *gateFixture) shell() *shell {
	f.t.Helper()
	return f.shellOn("xterm")
}

func (f *gateFixture) shellOn(term string) *shell {
	f.t.Helper()
	client, err := f.dial(f.login())
	if err != nil {
		f.t.Fatalf("dial the gate: %v", err)
	}
	f.t.Cleanup(func() { _ = client.Close() })
	session, err := client.NewSession()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := session.RequestPty(term, 24, 80, ssh.TerminalModes{ssh.ECHO: 1}); err != nil {
		f.t.Fatal(err)
	}
	screen := &sshgatetest.Screen{}
	session.Stdout = screen
	in, err := session.StdinPipe()
	if err != nil {
		f.t.Fatal(err)
	}
	if err := session.Shell(); err != nil {
		f.t.Fatal(err)
	}
	s := &shell{t: f.t, in: in, screen: screen, dir: f.backend.target.Dir}
	screen.Expect(f.t, sshgatetest.Prompt)
	return s
}

func (s *shell) send(keys string) {
	s.t.Helper()
	if _, err := io.WriteString(s.in, keys); err != nil {
		s.t.Fatal(err)
	}
}

// type_ sends keys one at a time, as a person does.
func (s *shell) typeKeys(keys ...string) {
	for _, k := range keys {
		s.send(k)
		time.Sleep(30 * time.Millisecond)
	}
}

func (s *shell) run(line string) {
	s.t.Helper()
	s.send(line + "\r")
	s.screen.Expect(s.t, sshgatetest.Prompt)
}

func (s *shell) blocked(keys string) {
	s.t.Helper()
	s.send(keys)
	s.screen.Expect(s.t, "[openidx] command blocked")
	s.screen.Expect(s.t, sshgatetest.Prompt)
}

func (s *shell) exists(name string) bool {
	_, err := os.Stat(filepath.Join(s.dir, name))
	return err == nil
}

// settled runs a permitted command, after which whatever was going to run has.
func (s *shell) settled() {
	s.t.Helper()
	s.send("echo settled-$((40+2))\r")
	s.screen.Expect(s.t, "settled-42")
	s.screen.Expect(s.t, sshgatetest.Prompt)
}

var noMarker = Rule{ID: "1", Name: "no forbidden files", MatchType: MatchRegex,
	Pattern: `^(touch|mkdir)\b.*forbidden`, Action: ActionBlock}

func TestABlockedCommandDoesNotRunOnTheTarget(t *testing.T) {
	f := newGate(t, noMarker)
	s := f.shell()

	s.run("touch allowed-1")
	if !s.exists("allowed-1") {
		t.Fatal("a permitted command did not run")
	}
	for i, line := range []string{
		"touch forbidden-1", "to''uch 'forbidden-2'", `\touch forbidden-3`, "env X=1 touch forbidden-4",
		"/usr/bin/env touch forbidden-5", "true; touch forbidden-6", "true && touch forbidden-7",
		"echo $(touch forbidden-8)", "bash -c 'touch forbidden-9'", "eval 'touch forbidden-10'",
		"nohup touch forbidden-11",
	} {
		s.blocked(line + "\r")
		s.settled()
		if m, _ := filepath.Glob(filepath.Join(s.dir, "forbidden*")); len(m) != 0 {
			t.Fatalf("case %d %q ran on the target: %v", i, line, m)
		}
	}
	got := f.backend.control.reported()
	if len(got) != 11 || got[0].Outcome != OutcomeBlocked || got[0].Command != "touch forbidden-1" {
		t.Errorf("reported %d matches, first %+v", len(got), got[0])
	}
}

// The rules know a full-screen program by the alternate screen, which a program
// only asks for on a terminal that has one. guacd calls its own "linux", which
// has none, so the gate names another to the target.
func TestTheTargetIsToldOfATerminalWithAnAlternateScreen(t *testing.T) {
	f := newGate(t, noMarker)
	for asked, told := range map[string]string{
		"linux": "xterm", "vt100": "xterm", "xterm": "xterm",
		"xterm-256color": "xterm-256color", "screen": "screen", "tmux-256color": "tmux-256color",
	} {
		s := f.shellOn(asked)
		s.send("echo \"[$TERM]\"\r")
		s.screen.Expect(t, "["+told+"]")
	}
}

// Keys sent in one piece can close a full-screen program and go on: what
// follows is read by the shell, and judged there.
func TestWhatFollowsTheKeyThatClosesAFullScreenProgramIsJudged(t *testing.T) {
	f := newGate(t, noMarker)
	s := f.shell()
	// A program that takes the alternate screen and leaves it at the next key.
	const pager = `printf '\033[?1049h'; read -rsn1; printf '\033[?1049l'`
	for i, keys := range []string{"qtouch forbidden-ahead\r", "\rtouch forbidden-after-enter\r", "qtouch fine-ahead\r"} {
		s.send(pager + "\r")
		s.screen.Expect(t, "\x1b[?1049h")
		s.send(keys)
		if i < 2 {
			s.screen.Expect(t, "[openidx] command blocked")
		}
		s.screen.Expect(t, sshgatetest.Prompt)
		s.settled()
	}
	if m, _ := filepath.Glob(filepath.Join(s.dir, "forbidden*")); len(m) != 0 {
		t.Errorf("ran on the target: %v", m)
	}
	if !s.exists("fine-ahead") {
		t.Error("a permitted command typed ahead did not run")
	}
}

// The same where the shell takes its time to draw the prompt: a line that
// cannot be seen yet is waited for, and refused when it does not come.
func TestWhatFollowsAFullScreenProgramWaitsForThePrompt(t *testing.T) {
	const pager = `printf '\033[?1049h'; read -rsn1; printf '\033[?1049l'`
	for _, c := range []struct{ name, delay, refusal string }{
		{"slow", "1", "[openidx] command blocked"},
		{"slower than the wait", "8", "[openidx] the command line could not be read"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newGate(t, noMarker)
			s := f.shell()
			for i, pieces := range [][]string{{"qtouch forbidden-late\r"}, {"qtouch forbidden-late-", "two", "\r"}} {
				s.send("PROMPT_COMMAND='PROMPT_COMMAND=; sleep " + c.delay + "'; " + pager + "\r")
				s.screen.Expect(t, "\x1b[?1049h")
				for _, p := range pieces {
					s.send(p)
					time.Sleep(time.Duration(i) * 200 * time.Millisecond)
				}
				s.screen.Expect(t, c.refusal)
				s.screen.Expect(t, sshgatetest.Prompt)
				s.settled()
			}
			if m, _ := filepath.Glob(filepath.Join(s.dir, "forbidden*")); len(m) != 0 {
				t.Errorf("ran on the target: %v", m)
			}
			s.send("touch fine-late\r")
			s.settled()
			if !s.exists("fine-late") {
				t.Error("a permitted command afterwards did not run")
			}
		})
	}
}

// Enter held down, and anything where no rule applies, reaches a full-screen
// program without a wait for each line.
func TestAFullScreenProgramIsNotSlowedWithoutNeed(t *testing.T) {
	const reader = `printf '\033[?1049h'; for i in {1..40}; do read -r; done; printf '\033[?1049ldone-%s' reading`
	for name, c := range map[string]struct {
		rules []Rule
		keys  string
	}{
		"Enter held down": {[]Rule{noMarker}, "\r"},
		"no rules":        {nil, "text\r"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newGate(t, c.rules...).shell()
			s.send(reader + "\r")
			s.screen.Expect(t, "\x1b[?1049h")
			start := time.Now()
			for range 40 {
				s.send(c.keys)
			}
			s.screen.Expect(t, "done-reading")
			if d := time.Since(start); d > 3*time.Second {
				t.Errorf("40 lines took %s", d)
			}
		})
	}
}

func TestLineEditingIsReadAsTheShellShowsIt(t *testing.T) {
	f := newGate(t, noMarker)
	s := f.shell()
	forbidden := func(how string) {
		t.Helper()
		s.settled()
		if m, _ := filepath.Glob(filepath.Join(s.dir, "forbidden*")); len(m) != 0 {
			t.Fatalf("%s ran on the target: %v", how, m)
		}
	}

	// Backspaces.
	s.typeKeys("touch forbidden-aX", "\x7f")
	s.blocked("\r")
	forbidden("typing with a backspace")

	// Cursor movement: the name is typed first and the command inserted.
	s.typeKeys("forbidden-b", "\x01", "touch ")
	s.blocked("\r")
	forbidden("inserting at the start of the line")

	// History recall: put the command in history without running it.
	s.run("history -s 'touch forbidden-c'")
	s.typeKeys("\x1b[A")
	s.screen.Expect(t, "forbidden-c")
	s.blocked("\r")
	forbidden("recalling from history")

	// Reverse search.
	s.run("history -s 'touch forbidden-r'")
	s.typeKeys("\x12", "forbidden-r")
	s.screen.Expect(t, "reverse-i-search")
	s.blocked("\r")
	forbidden("a history search")

	// Tab completion fills in the name the rule looks for.
	s.run("echo ok > for''bidden-source")
	s.typeKeys("touch extra forbid", "\t")
	s.screen.Expect(t, "den-source")
	s.blocked("\r")
	if s.exists("extra") {
		t.Fatal("a completed command ran")
	}
	// The same keys with a name the rule does not look for run.
	s.run("echo ok > harmless-source")
	s.typeKeys("touch extra harml", "\t", "\r")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.settled()
	if !s.exists("extra") {
		t.Fatal("a permitted completed command did not run")
	}

	// Ctrl-O runs a line as Enter does.
	s.typeKeys("touch forbidden-o")
	s.blocked("\x0f")
	// A continued line is judged whole.
	s.send("to\\\r")
	s.screen.Expect(t, "> ")
	s.blocked("uch forbidden-cont\r")
	if s.exists("forbidden-cont") {
		t.Fatal("a command split over two lines ran")
	}
	// Recall of a permitted command still runs it.
	s.run("touch allowed-again")
	if err := os.Remove(filepath.Join(s.dir, "allowed-again")); err != nil {
		t.Fatal(err)
	}
	s.typeKeys("\x1b[A", "\r")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.settled()
	if !s.exists("allowed-again") {
		t.Fatal("a recalled permitted command did not run")
	}
}

func TestAPasteOfSeveralLinesIsJudgedLineByLine(t *testing.T) {
	f := newGate(t, noMarker)
	s := f.shell()
	s.send("touch allowed-1\r\ntouch allowed-2\rtouch forbidden-1\rtouch allowed-3\r")
	s.screen.Expect(t, "[openidx] command blocked")
	s.settled()
	for name, want := range map[string]bool{
		"allowed-1": true, "allowed-2": true, "forbidden-1": false,
		// What followed the blocked line in the paste is dropped.
		"allowed-3": false,
	} {
		if s.exists(name) != want {
			t.Errorf("%s exists = %v, want %v", name, !want, want)
		}
	}
	// A client that brackets its paste is read the same way.
	s.send("\x1b[200~touch forbidden-2\n\x1b[201~")
	s.screen.Expect(t, "[openidx] command blocked")
	s.settled()
	if s.exists("forbidden-2") {
		t.Fatal("a bracketed paste ran")
	}
}

func TestTypingAheadOfTheShellIsStillJudged(t *testing.T) {
	f := newGate(t, noMarker)
	s := f.shell()
	s.send("sleep 1.5\r")
	time.Sleep(300 * time.Millisecond)
	s.typeKeys("touch forbidden-ahead")
	s.blocked("\r")
	s.settled()
	if s.exists("forbidden-ahead") {
		t.Fatal("a command typed ahead ran")
	}
}

func TestAnAllowListOverTheGate(t *testing.T) {
	f := newGate(t,
		Rule{ID: "1", MatchType: MatchRegex, Pattern: `^touch allowed-\d+$`, Action: ActionAllow, Priority: 1},
		Rule{ID: "2", MatchType: MatchRegex, Pattern: `.*`, Action: ActionBlock, Priority: 2},
	)
	s := f.shell()
	s.send("touch allowed-1\r")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.blocked("touch other\r")
	s.typeKeys("touch allowed-2X", "\x7f", "\r")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.send("touch allowed-3\r")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.blocked("sudo touch allowed-4\r")
	if !s.exists("allowed-1") || !s.exists("allowed-2") || !s.exists("allowed-3") || s.exists("other") || s.exists("allowed-4") {
		m, _ := filepath.Glob(filepath.Join(s.dir, "*"))
		t.Fatalf("the allow-list let the wrong things run: %v", m)
	}
}

func TestAlertPassesAndReports(t *testing.T) {
	f := newGate(t, Rule{ID: "1", Name: "watched", MatchType: MatchPrefix, Pattern: "touch", Action: ActionAlert})
	s := f.shell()
	s.run("touch watched-file")
	s.run("ls")
	s.settled()
	if !s.exists("watched-file") {
		t.Fatal("an alert rule stopped the command")
	}
	got := f.backend.control.reported()
	if len(got) != 1 || got[0].Outcome != OutcomeAlerted || got[0].Command != "touch watched-file" {
		t.Errorf("reported %+v", got)
	}
}

func TestACommandThatNeedsApproval(t *testing.T) {
	f := newGate(t, Rule{ID: "1", Name: "approve touch", MatchType: MatchPrefix, Pattern: "touch", Action: ActionApproval})
	s := f.shell()
	c := f.backend.control
	ask := func(line string) {
		t.Helper()
		s.send(line + "\r")
		select {
		case <-c.asked:
		case <-time.After(10 * time.Second):
			t.Fatal("no approval was asked for")
		}
		s.screen.Expect(t, "needs approval")
	}

	ask("touch approved-file")
	s.send("touch sneaked\r") // dropped while the line is held
	time.Sleep(300 * time.Millisecond)
	if s.exists("approved-file") || s.exists("sneaked") {
		t.Fatal("something ran before the decision")
	}
	c.approve <- true
	s.screen.Expect(t, sshgatetest.Prompt)

	ask("touch denied-file")
	c.approve <- false
	s.screen.Expect(t, "not approved")
	s.screen.Expect(t, sshgatetest.Prompt)

	ask("touch cancelled-file")
	s.send("\x03")
	s.screen.Expect(t, "cancelled")
	s.screen.Expect(t, sshgatetest.Prompt)

	s.settled()
	if !s.exists("approved-file") || s.exists("denied-file") || s.exists("cancelled-file") || s.exists("sneaked") {
		m, _ := filepath.Glob(filepath.Join(s.dir, "*"))
		t.Fatalf("on the target: %v", m)
	}
	var outcomes []string
	for _, m := range c.reported() {
		outcomes = append(outcomes, m.Outcome)
	}
	if strings.Join(outcomes, ",") != "approved,denied,cancelled" {
		t.Errorf("outcomes %v", outcomes)
	}
}

func TestRulesThatCannotBeReadBlock(t *testing.T) {
	f := newGate(t, noMarker)
	s := f.shell()
	f.backend.control.mu.Lock()
	f.backend.control.err = os.ErrDeadlineExceeded
	f.backend.control.mu.Unlock()
	s.send("touch allowed-1\r")
	s.screen.Expect(t, "could not be read")
	time.Sleep(200 * time.Millisecond)
	if s.exists("allowed-1") {
		t.Fatal("a command ran while the rules could not be read")
	}
}

// A password typed at a prompt that does not echo passes and is not kept;
// switching echo off elsewhere does not get a command past the rules.
func TestEchoOff(t *testing.T) {
	f := newGate(t, noMarker, Rule{ID: "2", Name: "seen", MatchType: MatchRegex, Pattern: "hunter", Action: ActionAlert})
	s := f.shell()
	s.send("read -s -p 'Password: ' pw; echo; echo \"got ${#pw}\"\r")
	s.screen.Expect(t, "Password: ")
	time.Sleep(200 * time.Millisecond)
	s.send("hunter2\r")
	s.screen.Expect(t, "got 7")
	for _, m := range f.backend.control.reported() {
		if contains(m.Command, "hunter2") {
			t.Errorf("a password was reported: %+v", m)
		}
	}
	s.run("stty -echo")
	s.blocked("touch forbidden-blind\r")
	if s.exists("forbidden-blind") {
		t.Fatal("a command typed with echo off ran")
	}
}

func TestExecAndForwardingOverTheGate(t *testing.T) {
	f := newGate(t, noMarker)
	dir := f.backend.target.Dir
	exec := func(command string) error {
		client, err := f.dial(f.login())
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		session, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		return session.Run(command)
	}
	if err := exec("touch allowed-exec"); err != nil {
		t.Errorf("a permitted exec: %v", err)
	}
	if err := exec("sh -c 'touch forbidden-exec'"); err == nil {
		t.Error("a blocked exec reported success")
	}
	if _, err := os.Stat(filepath.Join(dir, "allowed-exec")); err != nil {
		t.Error("the permitted exec did not run")
	}
	if _, err := os.Stat(filepath.Join(dir, "forbidden-exec")); err == nil {
		t.Error("the blocked exec ran")
	}

	client, err := f.dial(f.login())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if c, err := client.Dial("tcp", f.backend.target.Addr); err == nil {
		c.Close()
		t.Error("port forwarding was allowed")
	}
	if ln, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		ln.Close()
		t.Error("remote forwarding was allowed")
	}
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if ok, _ := session.SendRequest("auth-agent-req@openssh.com", true, nil); ok {
		t.Error("agent forwarding was allowed")
	}
	if ok, _ := session.SendRequest("x11-req", true, nil); ok {
		t.Error("x11 forwarding was allowed")
	}
	if err := session.Setenv("BASH_ENV", "/tmp/x"); err == nil {
		t.Error("an environment variable was set")
	}
	if err := session.RequestSubsystem("sftp"); err == nil {
		t.Error("sftp was allowed on an entry without file transfer")
	}
}

func TestAGateLoginOpensOnce(t *testing.T) {
	f := newGate(t, noMarker)
	user, pw := f.login()
	if _, err := f.dial(user, "wrong"); err == nil {
		t.Fatal("a wrong password opened the gate")
	}
	c, err := f.dial(user, pw)
	if err != nil {
		t.Fatalf("the login: %v", err)
	}
	defer c.Close()
	if c2, err := f.dial(user, pw); err == nil {
		c2.Close()
		t.Error("a spent login opened the gate again")
	}
	expired, epw, err := f.backend.tickets.Issue(context.Background(), Ticket{}, -time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if c3, err := f.dial(expired, epw); err == nil {
		c3.Close()
		t.Error("an expired login opened the gate")
	}
	// Ending the session closes its connection.
	close(f.backend.done)
	done := make(chan struct{})
	go func() { _ = c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("an ended session stayed connected")
	}
}

func TestSFTPWhereTheEntryAllowsFileTransfer(t *testing.T) {
	f := newGate(t, noMarker)
	f.backend.sftp = true
	client, err := f.dial(f.login())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	out, err := session.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := session.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("sftp on an entry with file transfer: %v", err)
	}
	if got, _ := io.ReadAll(out); string(got) != "sftp-server" {
		t.Errorf("the target's sftp server said %q", got)
	}
	other, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.RequestSubsystem("netconf"); err == nil {
		t.Error("another subsystem was allowed")
	}
}

// Enter is not the only key that runs a line.
func TestOtherKeysThatRunALine(t *testing.T) {
	f := newGate(t, noMarker)
	s := f.shell()
	forbidden := func(how string) {
		t.Helper()
		s.settled()
		if m, _ := filepath.Glob(filepath.Join(s.dir, "forbidden*")); len(m) != 0 {
			t.Fatalf("%s ran a command on the target: %v", how, m)
		}
	}

	// Readline takes the comment sign away and runs the rest.
	s.typeKeys("#touch forbidden-comment", "\x1b", "1", "\x1b")
	s.blocked("#")
	forbidden("Escape #")
	// It expands the line's substitutions in place.
	s.typeKeys("echo $(touch forbidden-expand)")
	s.blocked("\x1b\x05")
	forbidden("Escape Ctrl-E")
	// Clearing a refused line does not do so either.
	s.typeKeys("echo $(touch forbidden-clear)", "\x1b")
	s.blocked("\r")
	forbidden("Escape Enter")
	// A macro presses Enter by itself.
	s.typeKeys("#", "\x18(", "touch forbidden-macro", "\r")
	s.typeKeys("\x18)", "\x18e")
	time.Sleep(300 * time.Millisecond)
	s.send("\x03")
	s.screen.Expect(t, "^C")
	s.screen.Expect(t, sshgatetest.Prompt)
	forbidden("a keyboard macro")
	// An earlier line edited by history expansion.
	s.run("echo touch forbidden-history")
	s.send("!!:1-2\r")
	s.screen.Expect(t, "recall it with the arrow keys")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.send("^echo ^^\r")
	s.screen.Expect(t, "recall it with the arrow keys")
	s.screen.Expect(t, sshgatetest.Prompt)
	forbidden("history expansion")

	// The same keys on a permitted line, and Escape before other keys, work.
	s.typeKeys("#touch allowed-comment", "\x1b", "1", "\x1b", "#")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.settled()
	if !s.exists("allowed-comment") {
		t.Error("a permitted line did not run")
	}
	s.typeKeys("touch allowedX word", "\x1bb", "\x1b\x7f", "allowed-meta ", "\r")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.settled()
	if !s.exists("allowed-meta") {
		t.Error("a line edited with Escape keys did not run")
	}
}

// A shell without line editing takes an unfinished line on Ctrl-D.
func TestCtrlDInAShellWithoutLineEditing(t *testing.T) {
	if _, err := exec.LookPath("dash"); err != nil {
		t.Skip("no dash here")
	}
	f := newGate(t, noMarker)
	s := f.shell()
	s.send("PS1='dash> ' dash -i\r")
	s.screen.Expect(t, "dash> ")
	s.typeKeys("touch forbidden-eof")
	s.send("\x04")
	s.screen.Expect(t, "[openidx] command blocked")
	s.screen.Expect(t, "dash> ")
	s.typeKeys("touch forb", "\x04", "idden-split")
	s.send("\r")
	s.screen.Expect(t, "[openidx] command blocked")
	s.screen.Expect(t, "dash> ")
	s.typeKeys("touch allowed-eof", "\x04", "\x04")
	s.screen.Expect(t, "dash> ")
	// The shell ran that and began no new line for its prompt.
	s.typeKeys("touch forbidden-next", "\r")
	s.screen.Expect(t, "[openidx] command blocked")
	s.screen.Expect(t, "dash> ")
	s.send("exit\r")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.settled()
	if m, _ := filepath.Glob(filepath.Join(s.dir, "forbidden*")); len(m) != 0 {
		t.Fatalf("Ctrl-D ran %v", m)
	}
	if !s.exists("allowed-eof") {
		t.Error("a permitted command did not run")
	}
}

// Lines that are not typed out: an allow-list judges what is on the line, not
// what was typed on it.
func TestAnAllowListAndLinesTheShellFillsIn(t *testing.T) {
	f := newGate(t,
		Rule{ID: "1", MatchType: MatchPrefix, Pattern: "ls", Action: ActionAllow, Priority: 1},
		Rule{ID: "2", MatchType: MatchRegex, Pattern: `^(echo settled|history -s)`, Action: ActionAllow, Priority: 1},
		Rule{ID: "3", MatchType: MatchRegex, Pattern: `.*`, Action: ActionBlock, Priority: 2},
	)
	s := f.shell()
	// Ctrl-O runs the recalled line and fetches the one after it.
	s.run("history -s ls; history -s 'touch other-1'")
	s.typeKeys("\x1b[A", "\x1b[A")
	s.send("\x0f")
	s.screen.Expect(t, "touch other-1")
	time.Sleep(200 * time.Millisecond)
	s.blocked("\r")
	s.typeKeys("\x1b[A", "\x1b[A")
	s.send("\x0f")
	s.screen.Expect(t, "touch other-1")
	time.Sleep(200 * time.Millisecond)
	s.typeKeys(" ")
	s.blocked("\r")

	// A search shows its own text beside the line it found.
	s.run("history -s 'touch other-2 # ls'")
	s.typeKeys("\x12", "ls")
	s.screen.Expect(t, "other-2")
	s.blocked("\r")
	s.run("history -s 'ls -a'")
	s.typeKeys("\x12", "ls -", "\r")
	s.screen.Expect(t, sshgatetest.Prompt)

	// The body of a here-document does not leave the next command unread.
	s.send("ls <<x\r")
	s.screen.Expect(t, "> ")
	s.typeKeys("ls '", "\r")
	s.typeKeys("x", "\r")
	time.Sleep(300 * time.Millisecond)
	s.typeKeys("touch other-3", "\r")
	s.screen.Expect(t, "[openidx] command blocked")
	s.screen.Expect(t, sshgatetest.Prompt)
	s.run("ls")
	if m, _ := filepath.Glob(filepath.Join(s.dir, "other*")); len(m) != 0 {
		t.Fatalf("the allow-list let %v run", m)
	}
}
