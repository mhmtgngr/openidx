// Package ziti provides embedded per-service OpenZiti connectivity for the
// client: dial a named Ziti service in-process, and (for RDP/SSH/VNC/browser
// clients that speak plain TCP) bridge a service to a local 127.0.0.1 loopback
// port. No TUN driver / no elevation — matches the "embedded per-service dial"
// decision. Uses the same openziti/sdk-golang identity the agent enrolled.
package ziti

import (
	"fmt"
	"io"
	"net"
	"sync"

	"github.com/openziti/sdk-golang/ziti"

	"github.com/openidx/openidx/agent/internal/overlaypipe"
)

// Dialer holds a loaded Ziti context (an enrolled identity).
type Dialer struct {
	ctx ziti.Context
	// broker dials instead of ctx in a process that may not read the identity.
	broker func(service string) (net.Conn, error)
}

// NewDialer loads the enrolled Ziti identity file and initialises a context.
//
// When the identity is readable only by the Windows service, the service dials
// for this process.
func NewDialer(identityFile string) (*Dialer, error) {
	if overlaypipe.Needed(identityFile) {
		return &Dialer{broker: overlaypipe.Dial}, nil
	}
	cfg, err := ziti.NewConfigFromFile(identityFile)
	if err != nil {
		return nil, fmt.Errorf("load ziti identity: %w", err)
	}
	ctx, err := ziti.NewContext(cfg)
	if err != nil {
		return nil, fmt.Errorf("create ziti context: %w", err)
	}
	return &Dialer{ctx: ctx}, nil
}

// Dial opens a connection to the named Ziti service over the overlay.
func (d *Dialer) Dial(service string) (net.Conn, error) {
	if d.broker != nil {
		return d.broker(service)
	}
	return d.ctx.Dial(service)
}

// Close tears down the Ziti context.
func (d *Dialer) Close() {
	if d.ctx != nil {
		d.ctx.Close()
	}
}

// Bridge starts a local TCP listener on 127.0.0.1:0 that forwards every
// accepted connection to the named Ziti service over the overlay. It returns
// the local address (e.g. "127.0.0.1:54321") a plain-TCP client (RDP/SSH/VNC,
// or a browser) connects to, and a stop function. Runs until stop is called.
//
// Only programs of the user the agent runs as are let through. The overlay
// authorizes this device's identity, and every account on the machine can reach
// a loopback port, so without the check any of them would have this user's
// access while the bridge is open.
func (d *Dialer) Bridge(service string) (localAddr string, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("loopback listen: %w", err)
	}

	stop = serveBridge(ln, sameUser, func() (net.Conn, error) { return d.Dial(service) })
	return ln.Addr().String(), stop, nil
}

// serveBridge forwards each connection on ln that admit accepts to a new one
// from dial, until the returned function is called.
func serveBridge(ln net.Listener, admit func(net.Conn) error, dial func() (net.Conn, error)) (stop func()) {
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return // listener closed
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				if admit(c) != nil {
					return
				}
				zc, derr := dial()
				if derr != nil {
					return
				}
				defer zc.Close()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(zc, c); done <- struct{}{} }()
				go func() { _, _ = io.Copy(c, zc); done <- struct{}{} }()
				<-done
			}()
		}
	}()

	return func() {
		_ = ln.Close()
		wg.Wait()
	}
}
