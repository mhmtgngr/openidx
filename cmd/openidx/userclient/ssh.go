package userclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// What may reach ssh's command line. Neither can begin with a dash, and
// neither holds a space or a character a ProxyCommand's shell would act on.
var (
	sshHostPattern  = regexp.MustCompile(`^[A-Za-z0-9_:][A-Za-z0-9._:-]{0,252}$`)
	sshLoginPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}\$?$`)
)

// SSHOptions is one connection.
type SSHOptions struct {
	Target     string // an SSH entry's name or id, or a host; "login@" may precede it
	Login      string
	Port       int
	Reason     string
	TTLMinutes int
	Command    []string // run on the host instead of a shell

	Binary         string // the system ssh when empty
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// ExitError is ssh ending with a status of its own.
type ExitError struct{ Code int }

func (e *ExitError) Error() string { return fmt.Sprintf("ssh exited with status %d", e.Code) }

type sshEntry struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
	Port     int    `json:"port"`
	Username string `json:"username"`
}

type destination struct {
	host, login string
	port        int
}

func foldHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// pick chooses among the entries the person sees: by id, then name, then host.
// A target that is none of them is taken as a host and the server decides.
func pick(entries []sshEntry, target, login string) (destination, error) {
	var found []sshEntry
	for _, match := range []func(sshEntry) bool{
		func(e sshEntry) bool { return e.ID == target },
		func(e sshEntry) bool { return strings.EqualFold(e.Name, target) },
		func(e sshEntry) bool {
			return foldHost(e.Hostname) == foldHost(target) && (login == "" || e.Username == "" || e.Username == login)
		},
	} {
		for _, e := range entries {
			if match(e) {
				found = append(found, e)
			}
		}
		if len(found) > 0 {
			break
		}
	}
	if len(found) == 0 {
		if login == "" {
			return destination{}, fmt.Errorf("no SSH entry of yours is called %q; name the login with -l to use it as a host", Printable(target))
		}
		return destination{host: target, login: login}, nil
	}
	var chosen destination
	for i, e := range found {
		d := destination{host: e.Hostname, login: login, port: e.Port}
		if d.login == "" {
			d.login = e.Username
		}
		if i > 0 && d != chosen {
			names := make([]string, len(found))
			for j, f := range found {
				names[j] = Printable(f.Name) + " (" + Printable(f.ID) + ")"
			}
			return destination{}, fmt.Errorf("%q matches several entries, use one id: %s", Printable(target), strings.Join(names, ", "))
		}
		chosen = d
	}
	if chosen.login == "" {
		return destination{}, errors.New("the entry names no login; give one with -l")
	}
	return chosen, nil
}

// sshArgs builds ssh's argument list. Every value that comes from the person
// or the server is checked first, and the host follows "--".
func sshArgs(d destination, keyFile string, command []string) ([]string, error) {
	if !sshHostPattern.MatchString(d.host) {
		return nil, fmt.Errorf("%q is not a host name or address", Printable(d.host))
	}
	if !sshLoginPattern.MatchString(d.login) {
		return nil, fmt.Errorf("%q is not a login name", Printable(d.login))
	}
	if d.port < 0 || d.port > 65535 {
		return nil, fmt.Errorf("%d is not a port", d.port)
	}
	// Some versions of ssh read options after the host again.
	if len(command) > 0 && strings.HasPrefix(command[0], "-") {
		return nil, errors.New("the command to run cannot begin with '-'")
	}
	args := []string{"-i", keyFile, "-o", "IdentitiesOnly=yes", "-l", d.login}
	if d.port != 0 {
		args = append(args, "-p", strconv.Itoa(d.port))
	}
	args = append(args, "--", d.host)
	return append(args, command...), nil
}

// SSH gets a short-lived certificate for a key generated for this call, runs
// the system ssh with it and removes both.
func (c *Client) SSH(ctx context.Context, opts SSHOptions) error {
	// A signal before ssh runs stops the work here and still removes the key.
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	target, login := opts.Target, opts.Login
	if at := strings.LastIndex(target, "@"); at >= 0 {
		if login != "" {
			return errors.New("give the login once, as login@target or with -l")
		}
		login, target = target[:at], target[at+1:]
	}
	if target == "" || strings.HasPrefix(target, "-") {
		return fmt.Errorf("%q is not an entry or a host", Printable(opts.Target))
	}
	binary := opts.Binary
	if binary == "" {
		binary = "ssh"
	}
	binary, err := exec.LookPath(binary)
	if err != nil {
		return fmt.Errorf("find ssh: %w", err)
	}

	var listed struct {
		Entries []sshEntry `json:"entries"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/access/pam/entries?type=ssh", nil, &listed); err != nil {
		return err
	}
	dest, err := pick(listed.Entries, target, login)
	if err != nil {
		return err
	}
	if opts.Port != 0 {
		dest.port = opts.Port
	}

	dir, err := os.MkdirTemp("", "openidx-ssh-") // 0700
	if err != nil {
		return err
	}
	defer func() {
		if err := os.RemoveAll(dir); err != nil {
			_, _ = fmt.Fprintf(c.Notices, "Could not remove the key of this connection, remove it yourself: %s\n", dir)
		}
	}()
	keyFile := filepath.Join(dir, "id")
	// Checked before a certificate is asked for, which may spend an approval.
	args, err := sshArgs(dest, keyFile, opts.Command)
	if err != nil {
		return err
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	sshPublic, err := ssh.NewPublicKey(public)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(private, "openidx")
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(block), 0o600); err != nil {
		return err
	}

	var issued struct {
		Certificate string `json:"certificate"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/access/pam/connect/ssh", map[string]any{
		"host":        dest.host,
		"principal":   dest.login,
		"public_key":  strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPublic))),
		"reason":      opts.Reason,
		"ttl_minutes": opts.TTLMinutes,
	}, &issued); err != nil {
		return err
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(issued.Certificate))
	cert, ok := parsed.(*ssh.Certificate)
	if err != nil || !ok || !bytes.Equal(cert.Key.Marshal(), sshPublic.Marshal()) {
		return errors.New("the server did not return a certificate for this key")
	}
	// ssh reads <key>-cert.pub beside the key. Written from the parsed form.
	if err := os.WriteFile(keyFile+"-cert.pub", ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		return err
	}
	return run(ctx, exec.Command(binary, args...), opts)
}

// run waits for ssh. A signal that would end this process is passed on to ssh
// instead, so that the key is still removed afterwards.
func run(ctx context.Context, cmd *exec.Cmd, opts SSHOptions) error {
	cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.Stdin, opts.Stdout, opts.Stderr
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start ssh: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case sig := <-signals:
			// The terminal sends an interrupt to ssh itself.
			if sig != os.Interrupt {
				_ = cmd.Process.Signal(sig)
			}
		case err := <-done:
			var exit *exec.ExitError
			if errors.As(err, &exit) {
				return &ExitError{Code: exit.ExitCode()}
			}
			return err
		}
	}
}
