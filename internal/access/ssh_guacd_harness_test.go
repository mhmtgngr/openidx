//go:build linux

package access

// A real guacd and a real OpenSSH server for the SSH command rules, and a small
// client that speaks to guacd the protocol the Guacamole web application does.
//
// guacd is taken from OPENIDX_TEST_GUACD_ADDR (one already running on this
// host, for example the image the compose files ship, on the host network), or
// else started from the PATH. sshd is always started from the PATH, on a
// loopback port, as the user running the test. Where either is missing the
// tests are skipped; OPENIDX_TEST_REQUIRE_GUACD=1 makes that a failure.

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

func guacdUnavailable(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("OPENIDX_TEST_REQUIRE_GUACD") == "1" {
		t.Fatalf("OPENIDX_TEST_REQUIRE_GUACD is set, and %s", why)
	}
	t.Skipf("the real guacd tests need guacd (with its SSH plugin) and OpenSSH's sshd: %s", why)
}

func lookBinary(names ...string) string {
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// startDaemon runs a server in the foreground until the test ends, and waits
// for its port.
func startDaemon(t *testing.T, port int, name string, args ...string) {
	t.Helper()
	logFile, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	// guacd serves each connection from a child of its own: stop them with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		_ = cmd.Wait()
		if t.Failed() {
			out, _ := os.ReadFile(logFile.Name())
			if len(out) > 6000 {
				out = out[len(out)-6000:]
			}
			t.Logf("%s:\n%s", filepath.Base(name), out)
		}
		_ = logFile.Close()
	})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second)
		if err == nil {
			_ = c.Close()
			return
		}
		if time.Now().After(deadline) {
			out, _ := os.ReadFile(logFile.Name())
			t.Fatalf("%s did not listen: %s", name, out)
		}
	}
}

// startGuacd answers the address of a guacd and a directory it and the test
// can both read, for typescripts.
func startGuacd(t *testing.T) (addr, shared string) {
	t.Helper()
	if addr = os.Getenv("OPENIDX_TEST_GUACD_ADDR"); addr != "" {
		if shared = os.Getenv("OPENIDX_TEST_GUACD_DIR"); shared == "" {
			t.Fatal("OPENIDX_TEST_GUACD_ADDR needs OPENIDX_TEST_GUACD_DIR, a directory guacd writes and the test reads")
		}
		return addr, shared
	}
	bin := lookBinary("guacd", "/usr/sbin/guacd", "/usr/local/sbin/guacd")
	if bin == "" {
		guacdUnavailable(t, "guacd is not installed")
	}
	port := freeLoopbackPort(t)
	startDaemon(t, port, bin, "-f", "-b", "127.0.0.1", "-l", strconv.Itoa(port), "-L", "info")
	return "127.0.0.1:" + strconv.Itoa(port), t.TempDir()
}

// realTarget is an OpenSSH server.
type realTarget struct {
	host string
	port int
	// The server holds an ed25519, an ECDSA and an RSA host key, as an
	// installed one does. pin is the ed25519 one and ecdsaPin the ECDSA one,
	// as authorized_keys lines.
	pin, ecdsaPin string
	// user is who the test runs as, and key the private key sshd accepts.
	user, key string
	// dir is the shell's working and home directory.
	dir string
}

const targetPrompt = "target$ "

func startSSHD(t *testing.T) *realTarget {
	t.Helper()
	sshd := lookBinary("sshd", "/usr/sbin/sshd")
	keygen := lookBinary("ssh-keygen")
	sftp := ""
	for _, p := range []string{"/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server"} {
		if _, err := os.Stat(p); err == nil {
			sftp = p
		}
	}
	if sshd == "" || keygen == "" || sftp == "" {
		guacdUnavailable(t, "OpenSSH's sshd, ssh-keygen or sftp-server is not installed")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		// Privilege separation, which only a root sshd does.
		_ = os.MkdirAll("/run/sshd", 0o755)
	}
	dir := t.TempDir()
	etc, work := filepath.Join(dir, "etc"), filepath.Join(dir, "work")
	for _, d := range []string{etc, work} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, text string, mode os.FileMode) string {
		p := filepath.Join(etc, name)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var hostKeys strings.Builder
	for _, kind := range []string{"ed25519", "ecdsa", "rsa"} {
		p := filepath.Join(etc, "host_"+kind)
		if out, err := exec.Command(keygen, "-q", "-t", kind, "-N", "", "-f", p).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v %s", err, out)
		}
		fmt.Fprintf(&hostKeys, "HostKey %s\n", p)
	}
	public := func(kind string) string {
		b, err := os.ReadFile(filepath.Join(etc, "host_"+kind+".pub"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	// An RSA key in PEM: guacd 1.3 reads no other kind, and asks for the
	// passphrase of an OpenSSH-format one.
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	sshPub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	authorized := write("authorized_keys", string(ssh.MarshalAuthorizedKey(sshPub)), 0o600)
	// Every login, whoever's account runs the test, gets the same shell: no
	// startup files, a known prompt, history of its own.
	shell := write("shell", "#!/bin/sh\n"+
		"cd '"+work+"' || exit 1\n"+
		"export HOME='"+work+"' HISTFILE='"+work+"/.history' INPUTRC=/dev/null LANG=C.UTF-8 PS1='"+targetPrompt+"'\n"+
		"[ -n \"$SSH_ORIGINAL_COMMAND\" ] && exec sh -c \"$SSH_ORIGINAL_COMMAND\"\n"+
		"exec bash --noprofile --norc -i\n", 0o700)
	port := freeLoopbackPort(t)
	cfg := write("sshd_config", hostKeys.String()+
		"Port "+strconv.Itoa(port)+"\nListenAddress 127.0.0.1\n"+
		"PidFile "+filepath.Join(etc, "pid")+"\nAuthorizedKeysFile "+authorized+"\n"+
		// guacd 1.3 signs with SHA-1 whatever was negotiated, so only ssh-rsa
		// is offered.
		"PubkeyAcceptedAlgorithms ssh-rsa\n"+
		"PubkeyAuthentication yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"+
		"UsePAM no\nStrictModes no\nPrintMotd no\nPrintLastLog no\n"+
		"ForceCommand "+shell+"\nSubsystem sftp "+sftp+"\nLogLevel VERBOSE\n", 0o600)
	startDaemon(t, port, sshd, "-D", "-e", "-f", cfg)
	return &realTarget{host: "127.0.0.1", port: port, pin: public("ed25519"), ecdsaPin: public("ecdsa"),
		user: me.Username, key: string(pem.EncodeToMemory(block)), dir: work}
}

func (r *realTarget) has(name string) bool {
	_, err := os.Stat(filepath.Join(r.dir, name))
	return err == nil
}

func (r *realTarget) read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, name))
	if err != nil {
		t.Fatalf("on the target: %v", err)
	}
	return string(b)
}

// X11 keysyms, which is what the Guacamole protocol carries.
const (
	keyBackspace = 0xff08
	keyTab       = 0xff09
	keyEnter     = 0xff0d
	keyEscape    = 0xff1b
	keyLeft      = 0xff51
	keyUp        = 0xff52
	keyShift     = 0xffe1
	keyCtrl      = 0xffe3
)

// guacClient is one connection to guacd.
type guacClient struct {
	t    *testing.T
	conn net.Conn
	// args is what guacd asked for.
	args []string

	wmu sync.Mutex
	mu  sync.Mutex
	// errs is every error instruction, closed is closed when guacd ends the
	// connection, filesystem the SFTP filesystem's object, and acks the
	// replies to streams this client opened.
	errs       []string
	closed     chan struct{}
	filesystem string
	acks       map[string][]string
}

func guacInstruction(elements ...string) string {
	var b strings.Builder
	for i, e := range elements {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d.%s", utf8.RuneCountInString(e), e)
	}
	b.WriteByte(';')
	return b.String()
}

func readGuacInstruction(r *bufio.Reader) ([]string, error) {
	var out []string
	for {
		head, err := r.ReadString('.')
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(strings.TrimSuffix(head, "."))
		if err != nil || n < 0 || n > 1<<22 {
			return nil, fmt.Errorf("bad element length %q", head)
		}
		var e strings.Builder
		for i := 0; i < n; i++ {
			c, _, err := r.ReadRune()
			if err != nil {
				return nil, err
			}
			e.WriteRune(c)
		}
		out = append(out, e.String())
		sep, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		switch sep {
		case ';':
			return out, nil
		case ',':
		default:
			return nil, fmt.Errorf("bad separator %q", sep)
		}
	}
}

func (c *guacClient) write(elements ...string) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := io.WriteString(c.conn, guacInstruction(elements...))
	return err
}

func (c *guacClient) send(elements ...string) {
	c.t.Helper()
	if err := c.write(elements...); err != nil {
		c.t.Fatalf("send %s to guacd: %v", elements[0], err)
	}
}

// dialGuacd opens an SSH connection through guacd with the parameters given,
// as the Guacamole web application does: only those guacd asks for are sent.
func dialGuacd(t *testing.T, addr string, params map[string]string) *guacClient {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial guacd: %v", err)
	}
	c := &guacClient{t: t, conn: conn, closed: make(chan struct{}), acks: map[string][]string{}}
	t.Cleanup(func() { _ = conn.Close() })
	r := bufio.NewReader(conn)
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	c.send("select", "ssh")
	args, err := readGuacInstruction(r)
	if err != nil || args[0] != "args" {
		t.Fatalf("guacd answered select with %v (%v)", args, err)
	}
	c.args = args[1:]
	c.send("size", "1024", "768", "96")
	c.send("audio")
	c.send("video")
	c.send("image", "image/png")
	connect := []string{"connect"}
	for _, name := range c.args {
		if strings.HasPrefix(name, "VERSION_") {
			connect = append(connect, name)
			continue
		}
		connect = append(connect, params[name])
	}
	c.send(connect...)
	_ = conn.SetReadDeadline(time.Time{})
	go c.receive(r)
	return c
}

func (c *guacClient) receive(r *bufio.Reader) {
	defer close(c.closed)
	for {
		in, err := readGuacInstruction(r)
		if err != nil {
			return
		}
		switch in[0] {
		case "sync":
			// guacd drops a client that does not keep up.
			if len(in) > 1 && c.write("sync", in[1]) != nil {
				return
			}
		case "error":
			c.mu.Lock()
			c.errs = append(c.errs, strings.Join(in[1:], " "))
			c.mu.Unlock()
		case "filesystem":
			c.mu.Lock()
			c.filesystem = in[1]
			c.mu.Unlock()
		case "ack":
			if len(in) > 3 {
				c.mu.Lock()
				c.acks[in[1]] = append(c.acks[in[1]], in[3])
				c.mu.Unlock()
			}
		case "disconnect":
			return
		}
	}
}

func (c *guacClient) errors() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.errs...)
}

// ended waits for guacd to end the connection.
func (c *guacClient) ended(within time.Duration) bool {
	select {
	case <-c.closed:
		return true
	case <-time.After(within):
		return false
	}
}

func (c *guacClient) key(keysym int, pressed bool) {
	c.t.Helper()
	p := "0"
	if pressed {
		p = "1"
	}
	c.send("key", strconv.Itoa(keysym), p)
}

func (c *guacClient) press(keysym int) {
	c.t.Helper()
	c.key(keysym, true)
	c.key(keysym, false)
}

// typeText presses the keys of s; a carriage return is Enter.
func (c *guacClient) typeText(s string) {
	c.t.Helper()
	for _, r := range s {
		switch {
		case r == '\r':
			c.press(keyEnter)
		case r == '\t':
			c.press(keyTab)
		case r < 0x100:
			c.press(int(r))
		default:
			c.press(0x01000000 + int(r))
		}
	}
}

func (c *guacClient) ctrl(r rune) {
	c.t.Helper()
	c.key(keyCtrl, true)
	c.press(int(r))
	c.key(keyCtrl, false)
}

// paste sends text to the session's clipboard and presses Ctrl-Shift-V.
func (c *guacClient) paste(text string) {
	c.t.Helper()
	c.send("clipboard", "1", "text/plain")
	c.send("blob", "1", base64.StdEncoding.EncodeToString([]byte(text)))
	c.send("end", "1")
	c.key(keyCtrl, true)
	c.key(keyShift, true)
	c.press('V')
	c.key(keyShift, false)
	c.key(keyCtrl, false)
}

// upload writes a file over SFTP, as the web application's file browser does,
// and reports whether guacd said it was written.
func (c *guacClient) upload(path, text string, within time.Duration) error {
	c.t.Helper()
	var object string
	for deadline := time.Now().Add(within); object == ""; time.Sleep(50 * time.Millisecond) {
		c.mu.Lock()
		object = c.filesystem
		c.mu.Unlock()
		if object == "" && time.Now().After(deadline) {
			return errors.New("guacd offered no filesystem")
		}
	}
	const stream = "3"
	// ack answers the nth reply to the stream.
	ack := func(n int) error {
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			c.mu.Lock()
			got := c.acks[stream]
			c.mu.Unlock()
			if len(got) > n {
				if got[n] != "0" {
					return fmt.Errorf("guacd refused the upload with status %s", got[n])
				}
				return nil
			}
		}
		return errors.New("guacd did not answer the upload")
	}
	c.send("put", object, stream, "application/octet-stream", path)
	if err := ack(0); err != nil {
		return err
	}
	c.send("blob", stream, base64.StdEncoding.EncodeToString([]byte(text)))
	if err := ack(1); err != nil {
		return err
	}
	c.send("end", stream)
	return ack(2)
}
