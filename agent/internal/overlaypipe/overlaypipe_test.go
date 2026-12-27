package overlaypipe

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// overlayWith answers dials for one service name with an echo.
func overlayWith(name string) func(string) (net.Conn, error) {
	return func(service string) (net.Conn, error) {
		if service != name {
			return nil, errors.New("no such service: " + service)
		}
		near, far := net.Pipe()
		go func() { _, _ = io.Copy(far, far); _ = far.Close() }()
		return near, nil
	}
}

func brokered(service string) (net.Conn, error) {
	client, server := net.Pipe()
	go handle(server, overlayWith("signal"))
	return open(client, service)
}

// echoes checks that conn carries bytes both ways.
func echoes(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = conn.Write([]byte("{\"not\":\"ours\"}\nping")) }()
	want := "{\"not\":\"ours\"}\nping"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
		t.Fatalf("read back %q, %v", got, err)
	}
}

func TestTheConnectionIsCarriedAfterTheReply(t *testing.T) {
	conn, err := brokered("signal")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echoes(t, conn)
}

func TestARefusedServiceSaysWhy(t *testing.T) {
	for service, want := range map[string]string{"other": "no such service: other", "": "service is required"} {
		if _, err := brokered(service); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("open(%q) = %v, want %q", service, err, want)
		}
	}
}

func TestAnEndlessRequestIsCutOff(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		handle(server, func(string) (net.Conn, error) { t.Error("dialed"); return nil, io.EOF })
		close(done)
	}()
	_ = client.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = client.Write(make([]byte, 2*maxLine))
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("still reading a line longer than the limit")
	}
}
