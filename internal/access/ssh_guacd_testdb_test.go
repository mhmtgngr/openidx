//go:build linux

package access

// The SSH command rules against a real guacd and a real OpenSSH server
// (ssh_guacd_harness_test.go): the session is launched through the real
// handler, guacd is given the connection parameters the launch wrote for it,
// and keys are pressed as the Guacamole web application sends them. What ran is
// read from the files on the target, what the person saw from guacd's
// typescript of the terminal.

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/openidx/openidx/internal/access/sshgate/sshgatetest"
	"github.com/openidx/openidx/internal/vault"
)

type guacdFixture struct {
	*commandFixture
	sshd   *realTarget
	guacd  string
	shared string
}

func newGuacdFixture(t *testing.T) *guacdFixture {
	t.Helper()
	// Before the database, so that a machine without them says why.
	guacd, shared := startGuacd(t)
	sshd := startSSHD(t)
	f := &guacdFixture{commandFixture: newCommandFixture(t), sshd: sshd, guacd: guacd, shared: shared}
	s, err := f.svc.vaultSvc.Store(f.octx(), vault.StoreInput{Name: "sshd-" + f.suffix, Type: "ssh_key",
		Value: []byte(sshd.key), CreatedBy: f.admin, OwnerID: f.admin})
	if err != nil {
		t.Fatalf("store the target's key: %v", err)
	}
	f.secret = s.ID
	f.svc.config.GuacamoleRecordingPath = shared
	f.gate()
	return f
}

// sshdEntry is a recorded entry, so that there is a typescript to read, whose
// target is the OpenSSH server and whose host key is pinned to pin.
func (f *guacdFixture) sshdEntry(name, pin string) string {
	f.t.Helper()
	settings, _ := json.Marshal(map[string]string{"ssh_host_key": pin})
	id := f.entry(name, "ssh", "direct", f.sshd.port, string(settings))
	f.exec(`UPDATE pam_entries SET hostname = $1, vault_secret_id = $2, username = $3,
		record_session = true, allow_copy = true, allow_paste = true, allow_file_transfer = false WHERE id = $4`,
		f.sshd.host, f.secret, f.sshd.user, id)
	return id
}

// launch is the connection the broker was given for a launch of entryID.
func (f *guacdFixture) launch(entryID string) (map[string]string, string) {
	f.t.Helper()
	code, body := f.call(f.operator, http.MethodPost, "/pam/entries/"+entryID+"/connect", "{}")
	if code != http.StatusOK {
		f.t.Fatalf("connect: %d %v", code, body)
	}
	connID, _ := body["connection_id"].(string)
	f.broker.mu.Lock()
	defer f.broker.mu.Unlock()
	params := map[string]string{}
	for k, v := range f.broker.conns[connID].Params {
		params[k] = v
	}
	sessionID, _ := body["session_id"].(string)
	return params, sessionID
}

type guacSession struct {
	*guacClient
	screen    *sshgatetest.Screen
	sessionID string
}

// open connects guacd with params and follows its typescript.
func (f *guacdFixture) open(params map[string]string) *guacSession {
	f.t.Helper()
	// A container's guacd runs as its own user.
	_ = os.Chmod(f.shared, 0o777)
	// guacd numbers a typescript whose name is taken, as by an earlier
	// connection with the same parameters: follow the one this dial makes.
	name := filepath.Join(params["typescript-path"], params["typescript-name"])
	typescripts := func() []string {
		found, _ := filepath.Glob(name + "*")
		return slices.DeleteFunc(found, func(p string) bool { return strings.HasSuffix(p, ".timing") })
	}
	before := typescripts()
	s := &guacSession{guacClient: dialGuacd(f.t, f.guacd, params), screen: &sshgatetest.Screen{}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		read, path := 0, ""
		for {
			for _, p := range typescripts() {
				if path == "" && !slices.Contains(before, p) {
					path = p
				}
			}
			if data, err := os.ReadFile(path); err == nil && len(data) > read {
				_, _ = s.screen.Write(data[read:])
				read = len(data)
			}
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
			}
		}
	}()
	f.t.Cleanup(func() { close(stop); <-done })
	return s
}

// shell launches entryID and waits for the target's prompt.
func (f *guacdFixture) shell(entryID string) *guacSession {
	f.t.Helper()
	params, sessionID := f.launch(entryID)
	s := f.open(params)
	s.sessionID = sessionID
	s.screen.Expect(f.t, targetPrompt)
	return s
}

func (s *guacSession) expect(t *testing.T, text string) {
	t.Helper()
	s.screen.Expect(t, text)
}

// enter types a line, presses Enter and waits until the shell is at its prompt
// again.
func (s *guacSession) enter(t *testing.T, line string) {
	t.Helper()
	s.typeText(line + "\r")
	s.expect(t, targetPrompt)
}

// sync waits until everything before it has run.
func (s *guacSession) sync(t *testing.T, marker string) {
	t.Helper()
	s.typeText("echo " + marker + "-$((1+1))\r")
	s.expect(t, marker+"-2")
	s.expect(t, targetPrompt)
}

// blocked types keys that end in Enter and expects the line to be refused.
func (s *guacSession) blocked(t *testing.T, keys string) {
	t.Helper()
	s.typeText(keys)
	s.expect(t, "command blocked by the SSH command policy")
	s.promptAfterInterrupt(t)
}

// promptAfterInterrupt waits for the prompt that follows a Ctrl-C, the test's
// own or the one that clears a refused line. Now and then bash 5.2 takes one
// that comes right after other keys without drawing its prompt, on any
// terminal; as a person would, press it again.
func (s *guacSession) promptAfterInterrupt(t *testing.T) {
	t.Helper()
	if !s.screen.Within(3*time.Second, targetPrompt) {
		s.ctrl('c')
		s.expect(t, targetPrompt)
	}
}

func (f *guacdFixture) block(entryID, name, pattern string, priority int) string {
	f.t.Helper()
	return f.rule(map[string]interface{}{"name": name, "match_type": "regex", "pattern": pattern,
		"action": "block", "scope_type": "entry", "scope_value": entryID, "priority": priority})
}

func (f *guacdFixture) wantFiles(present, absent []string) {
	f.t.Helper()
	for _, n := range present {
		if !f.sshd.has(n) {
			f.t.Errorf("%s is not on the target", n)
		}
	}
	for _, n := range absent {
		if f.sshd.has(n) {
			f.t.Errorf("%s is on the target: a command that was not allowed reached it", n)
		}
	}
}

func TestRealGuacdCommandRules(t *testing.T) {
	f := newGuacdFixture(t)
	entry := f.sshdEntry("guacd-rules", f.sshd.pin)
	f.threeRules(entry)
	s := f.shell(entry)

	s.enter(t, "touch allowed")
	s.blocked(t, "touch typed-forbidden\r")
	s.blocked(t, "true; to''uch quoted-forbidden\r")
	s.enter(t, "mkdir alerted")
	s.sync(t, "one")
	f.wantFiles([]string{"allowed", "alerted"}, []string{"typed-forbidden", "quoted-forbidden"})

	t.Run("approval", func(t *testing.T) {
		s.typeText("cp /dev/null approved\r")
		s.expect(t, "needs approval")
		id := f.pending("cp /dev/null approved")
		// What is typed while it waits is dropped.
		s.typeText("touch typed-while-waiting\r")
		time.Sleep(300 * time.Millisecond)
		f.wantFiles(nil, []string{"approved", "typed-while-waiting"})
		if code, body := f.api(f.admin, http.MethodPost, "/pam/command-approvals/"+id+"/approve", ""); code != http.StatusOK {
			t.Fatalf("approve: %d %v", code, body)
		}
		s.expect(t, "approved")
		s.expect(t, targetPrompt)
		s.sync(t, "two")
		f.wantFiles([]string{"approved"}, []string{"typed-while-waiting"})

		s.typeText("cp /dev/null refused\r")
		s.expect(t, "needs approval")
		if code, body := f.api(f.admin, http.MethodPost, "/pam/command-approvals/"+f.pending("cp /dev/null refused")+"/deny", ""); code != http.StatusOK {
			t.Fatalf("deny: %d %v", code, body)
		}
		s.expect(t, "not approved")
		s.expect(t, targetPrompt)
		s.sync(t, "three")
		f.wantFiles(nil, []string{"refused"})

		s.typeText("cp /dev/null cancelled\r")
		s.expect(t, "needs approval")
		id = f.pending("cp /dev/null cancelled")
		s.ctrl('c')
		s.expect(t, "approval request cancelled")
		s.expect(t, targetPrompt)
		s.sync(t, "four")
		f.wantFiles(nil, []string{"cancelled"})
		if got := f.scalar(`SELECT status FROM ssh_command_approvals WHERE id = $1`, id); got != "cancelled" {
			t.Errorf("after Ctrl-C the request is %s", got)
		}
	})

	t.Run("editing", func(t *testing.T) {
		// Backspace makes a blocked line allowed, and an allowed one blocked.
		s.typeText("touch edit-forbidden")
		for range "forbidden" {
			s.press(keyBackspace)
		}
		s.enter(t, "fine")
		s.typeText("touch edit-forbiddeX")
		s.press(keyBackspace)
		s.blocked(t, "n\r")
		// Typed in the middle, after moving left.
		s.typeText("touch mid-dden")
		for range "dden" {
			s.press(keyLeft)
		}
		s.blocked(t, "forbi\r")
		// Ctrl-C throws the line away.
		s.typeText("touch ctrlc-forbidden")
		s.expect(t, "ctrlc-forbidden")
		s.ctrl('c')
		s.promptAfterInterrupt(t)
		s.enter(t, "touch after-ctrlc")
		s.sync(t, "five")
		f.wantFiles([]string{"edit-fine", "after-ctrlc"},
			[]string{"edit-forbidden", "mid-forbidden", "ctrlc-forbidden"})
	})

	t.Run("tab completion", func(t *testing.T) {
		s.enter(t, "mkdir comp-forbidden-dir comp-plain-dir")
		s.typeText("touch comp-forb\t")
		s.expect(t, "idden-dir/")
		s.blocked(t, "x\r")
		s.typeText("touch comp-pl\t")
		s.expect(t, "ain-dir/")
		s.enter(t, "x")
		s.sync(t, "six")
		f.wantFiles([]string{"comp-plain-dir/x"}, []string{"comp-forbidden-dir/x"})
	})

	t.Run("history", func(t *testing.T) {
		s.enter(t, "touch up-again")
		s.sync(t, "seven")
		if err := os.Remove(filepath.Join(f.sshd.dir, "up-again")); err != nil {
			t.Fatal(err)
		}
		s.press(keyUp)
		s.press(keyUp)
		s.expect(t, "up-again")
		s.enter(t, "")
		s.sync(t, "eight")
		f.wantFiles([]string{"up-again"}, nil)

		// A line run before a rule was written is judged when it is recalled.
		s.enter(t, "touch recalled-later")
		s.sync(t, "nine")
		if err := os.Remove(filepath.Join(f.sshd.dir, "recalled-later")); err != nil {
			t.Fatal(err)
		}
		f.block(entry, "no recall", `^touch\b.*recalled`, 1)
		s.press(keyUp)
		s.press(keyUp)
		s.expect(t, "recalled-later")
		s.blocked(t, "\r")
		s.ctrl('r')
		s.typeText("recalled-l")
		// The match is drawn with the searched text highlighted.
		s.expect(t, "recalled-l\x1b")
		s.blocked(t, "\r")
		s.enter(t, "true")
		s.blocked(t, "touch history-forbidden\r")
		s.typeText("!!\r")
		s.expect(t, "cannot be checked")
		s.expect(t, targetPrompt)
		s.sync(t, "ten")
		f.wantFiles(nil, []string{"recalled-later", "history-forbidden"})
	})

	t.Run("paste", func(t *testing.T) {
		s.paste("touch pasted-forbidden")
		s.expect(t, "pasted-forbidden")
		s.blocked(t, "\r")
		s.paste("touch pasted-first\ntouch pasted-second\n")
		s.expect(t, targetPrompt)
		s.expect(t, targetPrompt)
		s.sync(t, "eleven")
		f.wantFiles([]string{"pasted-first", "pasted-second"}, []string{"pasted-forbidden"})

		// The lines after a refused one depended on it and are dropped.
		s.paste("touch multi-before\ntouch multi-forbidden\ntouch multi-after\n")
		s.expect(t, "command blocked by the SSH command policy")
		s.expect(t, targetPrompt)
		s.sync(t, "twelve")
		f.wantFiles([]string{"multi-before"}, []string{"multi-forbidden", "multi-after"})

		s.paste("touch con-\\\nforbidden\n")
		s.expect(t, "command blocked by the SSH command policy")
		s.expect(t, targetPrompt)
		s.sync(t, "thirteen")
		f.wantFiles(nil, []string{"con-forbidden"})
	})

	t.Run("resize", func(t *testing.T) {
		s.send("size", "420", "480", "96")
		var cols int
		for deadline := time.Now().Add(10 * time.Second); ; {
			s.enter(t, "stty size > size")
			s.sync(t, "size")
			parts := strings.Fields(f.sshd.read(t, "size"))
			cols, _ = strconv.Atoi(parts[len(parts)-1])
			if cols < 80 || time.Now().After(deadline) {
				break
			}
		}
		if cols <= 0 || cols >= 80 {
			t.Fatalf("the target's terminal is %d columns wide after the window shrank", cols)
		}
		// Lines that wrap at the new width.
		pad := strings.Repeat("p", 2*cols)
		s.blocked(t, "touch "+pad+" wrapped-forbidden\r")
		held := "cp /dev/null " + pad
		s.typeText(held + "\r")
		s.expect(t, "needs approval")
		if code, body := f.api(f.admin, http.MethodPost, "/pam/command-approvals/"+f.pending(held)+"/approve", ""); code != http.StatusOK {
			t.Fatalf("approve: %d %v", code, body)
		}
		s.expect(t, targetPrompt)
		s.sync(t, "wide")
		f.wantFiles([]string{pad}, []string{"wrapped-forbidden"})
		s.send("size", "1024", "768", "96")
		time.Sleep(500 * time.Millisecond)
		s.sync(t, "restored")
	})

	// A full-screen program has the keys: the rules do not read what is
	// written in it, and the shell is judged again once it is left.
	t.Run("full screen", func(t *testing.T) {
		if lookBinary("vi") == "" || lookBinary("less") == "" {
			guacdUnavailable(t, "vi or less is not installed")
		}
		s.typeText("vi -u NONE -i NONE note\r")
		time.Sleep(time.Second)
		s.typeText("itouch vi-forbidden\rcp /dev/null vi-held")
		s.press(keyEscape)
		time.Sleep(300 * time.Millisecond)
		s.typeText(":wq\r")
		s.expect(t, targetPrompt)
		s.sync(t, "fourteen")
		if got := f.sshd.read(t, "note"); got != "touch vi-forbidden\ncp /dev/null vi-held\n" {
			t.Errorf("what was written in the editor is %q", got)
		}
		f.wantFiles(nil, []string{"vi-forbidden", "vi-held"})
		s.blocked(t, "touch after-vi-forbidden\r")
		s.sync(t, "fifteen")
		// A paste that closes the pager and goes on is read by the shell.
		s.typeText("less note\r")
		s.expect(t, "vi-held")
		s.paste("qtouch after-less-forbidden\n")
		s.expect(t, "command blocked by the SSH command policy")
		s.expect(t, targetPrompt)
		s.sync(t, "sixteen")
		f.wantFiles(nil, []string{"after-vi-forbidden", "after-less-forbidden"})
	})

	for result, outcome := range map[string]string{"blocked": "failure", "alerted": "success", "approved": "success", "denied": "failure"} {
		if !f.audit.has("pam.command_policy", outcome, map[string]interface{}{"result": result, "entry_id": entry}) {
			t.Errorf("no audit event for a %s command", result)
		}
	}
	if errs := s.errors(); len(errs) > 0 {
		t.Errorf("guacd reported %v", errs)
	}

	// Ending the session ends it in guacd too.
	f.exec(`UPDATE pam_entry_sessions SET status = 'ended', ended_at = NOW() WHERE id = $1`, s.sessionID)
	if !s.ended(pamTerminalWatchInterval + 10*time.Second) {
		t.Fatal("guacd kept a session the gate was to cut")
	}
	_ = s.write("key", "100", "1")
}

// noShell is a connection guacd must end without the target's prompt.
func (f *guacdFixture) noShell(params map[string]string, why string) {
	f.t.Helper()
	s := f.open(params)
	if !s.ended(30 * time.Second) {
		f.t.Errorf("%s: guacd kept the connection", why)
	}
	if strings.Contains(s.screen.All(), targetPrompt) {
		f.t.Errorf("%s: a shell opened on the target", why)
	}
}

func copyParams(p map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range p {
		out[k] = v
	}
	return out
}

func TestRealGuacdHostKeysAndLogins(t *testing.T) {
	f := newGuacdFixture(t)
	entry := f.sshdEntry("guacd-pins", f.sshd.pin)
	f.threeRules(entry)

	// guacd refuses a gate that does not hold the key it was told to expect.
	params, _ := f.launch(entry)
	wrong := copyParams(params)
	wrong["host-key"] = knownhosts.Line(
		[]string{knownhosts.Normalize(net.JoinHostPort(params["hostname"], params["port"]))}, otherHostKey(t))
	f.noShell(wrong, "another host key for the gate")
	// The login is still unspent: guacd never sent it.
	s := f.open(params)
	s.expect(t, targetPrompt)

	f.noShell(copyParams(params), "a spent gate login")
	one, _ := f.launch(entry)
	two, _ := f.launch(entry)
	one["password"] = two["password"]
	f.noShell(one, "another login's password")
	s.sync(t, "still")

	// The gate refuses a target that does not hold the entry's pinned key.
	other := f.sshdEntry("guacd-wrong-pin", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherHostKey(t)))))
	f.threeRules(other)
	params, _ = f.launch(other)
	f.noShell(params, "a target that does not match the pin")

	// Without command rules guacd reaches the target itself, and holds it to
	// the same pin. It asks the server for its ECDSA key, so that is the one
	// to pin.
	direct := f.sshdEntry("guacd-direct", f.sshd.ecdsaPin)
	d := f.shell(direct)
	d.enter(t, "touch direct-forbidden")
	d.sync(t, "direct")
	f.wantFiles([]string{"direct-forbidden"}, nil)
	params, _ = f.launch(f.sshdEntry("guacd-direct-wrong-pin",
		strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherHostKey(t))))))
	f.noShell(params, "guacd to a target that does not match the pin")
}

func TestRealGuacdFileTransfer(t *testing.T) {
	f := newGuacdFixture(t)
	allowed, denied := f.sshdEntry("guacd-sftp", f.sshd.pin), f.sshdEntry("guacd-no-sftp", f.sshd.pin)
	f.exec(`UPDATE pam_entries SET allow_file_transfer = true WHERE id = $1`, allowed)
	f.threeRules(allowed)
	f.threeRules(denied)

	// A session guacd opens itself logs in twice too, and holds both to the pin.
	unruled := f.sshdEntry("guacd-sftp-direct", f.sshd.ecdsaPin)
	f.exec(`UPDATE pam_entries SET allow_file_transfer = true WHERE id = $1`, unruled)
	u := f.shell(unruled)
	if err := u.upload(filepath.Join(f.sshd.dir, "uploaded-direct"), "x", 15*time.Second); err != nil {
		t.Fatalf("upload on a session without rules: %v", err)
	}

	s := f.shell(allowed)
	if err := s.upload(filepath.Join(f.sshd.dir, "uploaded"), "over sftp\n", 15*time.Second); err != nil {
		t.Fatalf("upload where file transfer is allowed: %v", err)
	}
	if got := f.sshd.read(t, "uploaded"); got != "over sftp\n" {
		t.Errorf("uploaded %q", got)
	}

	params, _ := f.launch(denied)
	if params["enable-sftp"] != "false" {
		t.Errorf("enable-sftp is %q where file transfer is not allowed", params["enable-sftp"])
	}
	d := f.open(params)
	d.expect(t, targetPrompt)
	if err := d.upload(filepath.Join(f.sshd.dir, "not-uploaded"), "x", 3*time.Second); err == nil {
		t.Error("a file was uploaded where file transfer is not allowed")
	}
	// guacd asking for it anyway gets no second login.
	params, _ = f.launch(denied)
	params["enable-sftp"] = "true"
	delete(params, "sftp-disable-upload")
	a := f.open(params)
	if err := a.upload(filepath.Join(f.sshd.dir, "asked-anyway"), "x", 5*time.Second); err == nil {
		t.Error("guacd asked for SFTP on an entry that does not allow it, and got it")
	}
	f.wantFiles([]string{"uploaded"}, []string{"not-uploaded", "asked-anyway"})
}
