//go:build windows

package overlaypipe

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// servePipe runs a broker on a pipe of its own and returns the pipe's name.
func servePipe(t *testing.T, owner string) string {
	t.Helper()
	name := `\\.\pipe\openidx-test-` + strings.ReplaceAll(t.Name(), "/", "-")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, name, "O:"+owner+pipeSDDL, overlayWith("signal"), signFor) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return name
}

func dialSoon(name, service string) (conn net.Conn, err error) {
	for range 50 {
		conn, err = dialPipe(name, service)
		if err == nil || !strings.Contains(err.Error(), "cannot find") {
			return conn, err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return conn, err
}

func TestThePipeCarriesAnOverlayConnection(t *testing.T) {
	name := servePipe(t, "BA")
	conn, err := dialSoon(name, "signal")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echoes(t, conn)
	if _, err := dialPipe(name, "other"); err == nil || !strings.Contains(err.Error(), "no such service") {
		t.Errorf("an unknown service: %v", err)
	}
}

func TestABrokerOfAnotherAccountIsNotUsed(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name := servePipe(t, user.User.Sid.String())
	if _, err := dialSoon(name, "signal"); err == nil || !strings.Contains(err.Error(), "not to the OpenIDX service") {
		t.Errorf("dialed a pipe of an ordinary account: %v", err)
	}
}
