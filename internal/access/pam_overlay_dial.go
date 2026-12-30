// Package access — how the service itself connects to a PAM SSH target.
//
// The command gate and the browser terminal log in to the target from this
// process. For an overlay entry the broker's intercept address (dialTarget)
// means nothing here: only the ziti-tunnel beside the OpenZiti broker's guacd
// captures it. These connections are dialed through the service's own overlay
// identity instead, and never to the entry's real host.
package access

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
)

// pamSSHDialTimeout bounds opening the connection and, over the overlay, the
// SSH handshake on it.
const pamSSHDialTimeout = 15 * time.Second

var errPamOverlayDown = errors.New("this entry is reached over the OpenZiti overlay, which is not connected")

var errPamServiceNotProxied = errors.New("a PAM entry's OpenZiti service is reached through its entry only")

// pamOverlay is the manager this service dials overlay entries through, or
// errPamOverlayDown.
func (s *Service) pamOverlay() (*ZitiManager, error) {
	zm := s.ziti()
	if zm == nil || !zm.canDial() {
		return nil, errPamOverlayDown
	}
	return zm, nil
}

// dialPamTargetSSH opens an SSH client to the entry's target: over the overlay
// for an overlay entry, directly for any other.
func (s *Service) dialPamTargetSSH(ctx context.Context, entry *pamLaunchEntry, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	addr := net.JoinHostPort(entry.Hostname, strconv.Itoa(entry.Port))
	if err := pamTargetRefusal(ctx, entry.Hostname, entry.ReachMode == "ziti"); err != nil {
		return nil, fmt.Errorf("the entry's target is not allowed: %w", err)
	}
	if entry.ReachMode != "ziti" {
		return sshDialWithTimeout("tcp", addr, cfg, pamSSHDialTimeout)
	}
	zm, err := s.pamOverlay()
	if err != nil {
		return nil, err
	}
	if entry.ZitiServiceName == "" {
		return nil, errors.New("this entry has no OpenZiti service")
	}
	dctx, cancel := context.WithTimeout(ctx, pamSSHDialTimeout)
	defer cancel()
	conn, err := zm.dialOverlay(dctx, entry.ZitiServiceName)
	if err != nil && zm.refreshOverlayService(entry.ZitiServiceName) {
		conn, err = zm.dialOverlay(dctx, entry.ZitiServiceName)
	}
	if err != nil {
		return nil, err
	}
	// A far end that never answers would otherwise hold the handshake open.
	expire := time.AfterFunc(pamSSHDialTimeout, func() { _ = conn.Close() })
	client, err := sshClientOver(conn, addr, cfg)
	if !expire.Stop() && err == nil {
		_ = client.Close()
		return nil, fmt.Errorf("ssh handshake over the overlay took longer than %s", pamSSHDialTimeout)
	}
	return client, err
}

// refreshOverlayService asks the controller for one service again and reports
// whether that changed what this identity knows of it. The overlay context
// lists its services every few minutes, so an entry just put on the overlay, or
// taken off and put back, is unknown to it or known by its old id until then.
func (zm *ZitiManager) refreshOverlayService(serviceName string) bool {
	zm.mu.RLock()
	zc := zm.zitiCtx
	zm.mu.RUnlock()
	if zc == nil {
		return false
	}
	before, known := zc.GetService(serviceName)
	now, err := zc.RefreshService(serviceName)
	if err != nil || now == nil || now.ID == nil {
		return false
	}
	return !known || before.ID == nil || *before.ID != *now.ID
}

// sshClientOver runs the SSH handshake on conn, which it closes on failure.
// addr names the target to the host-key check.
func sshClientOver(conn net.Conn, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}
