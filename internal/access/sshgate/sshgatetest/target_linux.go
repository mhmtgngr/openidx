//go:build linux

// Package sshgatetest is an SSH target for tests of the command rules: an
// in-process SSH server that runs a real interactive bash on a real pty, so a
// test can show what ran on the target and what did not.
package sshgatetest

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// The login the target accepts.
const (
	User     = "deploy"
	Password = "target-password"
)

// Prompt is what the target's shell prints before a command line.
const Prompt = "target$ "

// Target is a running test target.
type Target struct {
	Addr    string
	HostKey string // authorized_keys line
	// Dir is the shell's working and home directory.
	Dir string
}

// openPTY opens a pseudo-terminal pair.
func openPTY() (master, slave *os.File, err error) {
	master, err = os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	if err = unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		return nil, nil, err
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	return master, slave, err
}

func setSize(f *os.File, cols, rows uint32) {
	_ = unix.IoctlSetWinsize(int(f.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: uint16(cols), Row: uint16(rows)})
}

// StartTarget starts a target that is stopped when the test ends.
func StartTarget(t testing.TB) *Target {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is not installed")
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if m.User() == User && string(p) == Password {
			return nil, nil
		}
		return nil, fmt.Errorf("wrong login")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tg := &Target{
		Addr:    ln.Addr().String(),
		HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))),
		Dir:     t.TempDir(),
	}
	var conns []net.Conn
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns = append(conns, c)
			go tg.serve(c, cfg)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		<-done
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return tg
}

func (tg *Target) serve(conn net.Conn, cfg *ssh.ServerConfig) {
	defer conn.Close()
	server, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, requests, err := nc.Accept()
		if err != nil {
			return
		}
		go tg.session(ch, requests)
	}
}

func (tg *Target) env() []string {
	return []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + tg.Dir, "LANG=C.UTF-8",
		"PS1=" + Prompt, "HISTFILE=" + tg.Dir + "/.history", "INPUTRC=/dev/null",
	}
}

func (tg *Target) session(ch ssh.Channel, requests <-chan *ssh.Request) {
	var master, slave *os.File
	var cmd *exec.Cmd
	term := "xterm"
	defer func() {
		if cmd != nil && cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		if master != nil {
			_ = master.Close()
		}
		_ = ch.Close()
	}()
	exit := func(err error) {
		status := uint32(0)
		if err != nil {
			status = 1
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{status}))
		_ = ch.Close()
	}
	start := func(args ...string) bool {
		cmd = exec.Command(args[0], args[1:]...)
		cmd.Dir, cmd.Env = tg.Dir, append(tg.env(), "TERM="+term)
		if slave == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
			return cmd.Start() == nil
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
		if cmd.Start() != nil {
			return false
		}
		_ = slave.Close()
		return true
	}
	for r := range requests {
		ok := false
		switch r.Type {
		case "pty-req":
			var p struct {
				Term                          string
				Cols, Rows, WidthPx, HeightPx uint32
				Modes                         string
			}
			if ssh.Unmarshal(r.Payload, &p) == nil {
				var err error
				if master, slave, err = openPTY(); err == nil {
					setSize(master, p.Cols, p.Rows)
					term, ok = p.Term, true
				}
			}
		case "window-change":
			var w struct{ Cols, Rows, WidthPx, HeightPx uint32 }
			if ssh.Unmarshal(r.Payload, &w) == nil && master != nil {
				setSize(master, w.Cols, w.Rows)
			}
		case "shell":
			// --noprofile --norc keeps the machine's own startup files out.
			if ok = master != nil && start("bash", "--noprofile", "--norc", "-i"); ok {
				m, c := master, cmd
				copied := make(chan struct{})
				go func() { _, _ = io.Copy(ch, m); close(copied) }()
				go func() { _, _ = io.Copy(m, ch) }()
				go func() {
					err := c.Wait()
					<-copied
					exit(err)
				}()
			}
		case "subsystem":
			// Stands in for an SFTP server: it says so and ends.
			var p struct{ Name string }
			if ssh.Unmarshal(r.Payload, &p) == nil && p.Name == "sftp" {
				ok = true
				go func() { _, _ = io.WriteString(ch, "sftp-server"); exit(nil) }()
			}
		case "exec":
			var p struct{ Command string }
			if ssh.Unmarshal(r.Payload, &p) == nil && start("sh", "-c", p.Command) {
				ok = true
				c := cmd
				m := master
				if m != nil {
					go func() { _, _ = io.Copy(ch, m) }()
				}
				go func() { exit(c.Wait()) }()
			}
		}
		if r.WantReply {
			_ = r.Reply(ok, nil)
		}
	}
}
