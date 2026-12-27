package ziti

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// bridgeTo serves a bridge whose far end echoes, and returns its address and a
// count of the dials it made.
func bridgeTo(t *testing.T, admit func(net.Conn) error) (addr string, dials chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dials = make(chan struct{}, 8)
	stop := serveBridge(ln, admit, func() (net.Conn, error) {
		dials <- struct{}{}
		near, far := net.Pipe()
		go func() { _, _ = io.Copy(far, far); _ = far.Close() }()
		return near, nil
	})
	t.Cleanup(stop)
	return ln.Addr().String(), dials
}

func dialBridge(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	return c
}

// theBridgeServesItsOwnUser uses the platform's own check: this process opened
// the connection, so it is let through.
func theBridgeServesItsOwnUser(t *testing.T) {
	t.Helper()
	addr, _ := bridgeTo(t, sameUser)
	c := dialBridge(t, addr)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "ping" {
		t.Fatalf("our own connection was not served: %q, %v", got, err)
	}
}

func TestTheBridgeServesItsOwnUser(t *testing.T) { theBridgeServesItsOwnUser(t) }

// TestARefusedConnectionNeverReachesTheOverlay: closed before the service is
// dialed.
func TestARefusedConnectionNeverReachesTheOverlay(t *testing.T) {
	addr, dials := bridgeTo(t, func(net.Conn) error { return errors.New("another user") })
	c := dialBridge(t, addr)
	if _, err := io.ReadAll(c); errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if len(dials) != 0 {
		t.Error("the overlay was dialed for a refused connection")
	}
}
