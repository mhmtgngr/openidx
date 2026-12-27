//go:build !windows

package control

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// socketName is the control socket's file name.
const socketName = "openidx-agent.sock"

// socketPath returns the control socket path: $XDG_RUNTIME_DIR/openidx-agent.sock
// when that is set, else ~/.openidx/run/openidx-agent.sock.
//
// It used to fall back to the temp directory. /tmp is shared, so another
// account could take the name first and answer the desktop app in the engine's
// place. client/lib/engine/desktop_engine_client.dart holds the same rule.
func socketPath() (string, error) {
	if base := os.Getenv("XDG_RUNTIME_DIR"); base != "" {
		return filepath.Join(base, socketName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("no place for the control socket: XDG_RUNTIME_DIR is unset and %w", err)
	}
	return filepath.Join(home, ".openidx", "run", socketName), nil
}

// ensureOwnerOnlyDir makes dir a directory only this user can enter, and
// refuses one that belongs to somebody else or is a link to elsewhere.
func ensureOwnerOnlyDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not a directory of this user", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return os.Chmod(dir, 0o700) //nolint:gosec // G302: a directory needs its execute bit
	}
	return nil
}

// ownUserListener hands out only connections made by the user the engine runs
// as. The socket's mode already keeps others out; this holds when the mode does
// not, as on a file system that ignores it.
type ownUserListener struct{ net.Listener }

func (l ownUserListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := checkPeer(conn, uint32(os.Geteuid())); err == nil { //nolint:gosec // G115: a uid is never negative on Unix
			return conn, nil
		}
		_ = conn.Close()
	}
}

// checkPeer reports why conn must not be served, or nil when the process at its
// other end runs as want.
func checkPeer(conn net.Conn, want uint32) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("%T is not a Unix socket connection", conn)
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return err
	}
	var uid uint32
	var credErr error
	if err := raw.Control(func(fd uintptr) { uid, credErr = peerUID(fd) }); err != nil {
		return err
	}
	if credErr != nil {
		return credErr
	}
	if uid != want {
		return fmt.Errorf("the peer runs as user %d, not %d", uid, want)
	}
	return nil
}

// newListener creates a 0600 Unix domain socket, removing any stale socket
// first. The empty token signals to the server that no bearer is required —
// filesystem permissions (owner-only) are the access control on UDS.
//
// THE WINDOW THIS CLOSES. The sequence used to be `net.Listen` then
// `os.Chmod(0600)`, and a unix socket is created with 0777 &^ umask. A daemon's
// usual umask is 022, so between those two calls the socket sat at 0755 —
// world-connectable — at a path anyone can predict, because socketPath() is a
// fixed name under $XDG_RUNTIME_DIR or, at the time, /tmp. Whoever connected in
// that window reached a control surface with no other authentication: /token
// hands out the signed-in user's access token, /pam/connect launches a
// privileged session, /ziti/dial opens the overlay. The chmod that followed
// would not have closed an already-accepted connection.
//
// Narrowing the umask around the bind makes the socket 0600 from the moment it
// exists, so there is no window rather than a small one. Umask is
// process-global and not goroutine-safe, which is why it is set and restored
// around this one call: newListener runs once, at startup, before the agent
// starts anything that writes files.
//
// The chmod is kept. It is now belt rather than the control — it also repairs a
// socket left by an older build, and it fails loudly if the umask had no effect
// on some filesystem that ignores permission bits for sockets.
func newListener() (ln net.Listener, addr, token string, err error) {
	path, err := socketPath()
	if err != nil {
		return nil, "", "", err
	}
	if os.Getenv("XDG_RUNTIME_DIR") == "" {
		if err := ensureOwnerOnlyDir(filepath.Dir(path)); err != nil {
			return nil, "", "", fmt.Errorf("control socket directory: %w", err)
		}
	}
	// Remove a stale socket left by a crashed prior run.
	if fi, statErr := os.Stat(path); statErr == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, "", "", fmt.Errorf("control path %s exists and is not a socket", path)
		}
		_ = os.Remove(path)
	}

	ln, err = bindOwnerOnly(path)
	if err != nil {
		return nil, "", "", fmt.Errorf("listen on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = ln.Close()
		return nil, "", "", fmt.Errorf("chmod %s: %w", path, err)
	}
	return ownUserListener{ln}, path, "", nil
}

// bindOwnerOnly binds a Unix socket that is 0600 FROM THE MOMENT IT EXISTS.
//
// Separate from newListener so the invariant is testable without racing it: a
// test can call this under a permissive umask and read the mode with no chmod
// in between, which is the only way to observe the window rather than the state
// after it closed. Reading the mode after newListener proves the chmod ran; it
// says nothing about what the socket was in between.
func bindOwnerOnly(path string) (net.Listener, error) {
	prev := syscall.Umask(0o177) // clear everything but owner rw
	defer syscall.Umask(prev)
	return net.Listen("unix", path)
}

// cleanupListener removes the UDS file after shutdown.
func cleanupListener(addr string) {
	if addr != "" {
		_ = os.Remove(addr)
	}
}
