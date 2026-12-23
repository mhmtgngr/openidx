package access

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/server"
)

// overlayTestManager is a ZitiManager whose service dials go to addr, counting
// the dials per service. No controller is involved: the dial seam stands in for
// the SDK.
type overlayTestManager struct {
	zm    *ZitiManager
	mu    sync.Mutex
	dials map[string]int
}

func newOverlayTestManager(t *testing.T, addr string) *overlayTestManager {
	t.Helper()
	o := &overlayTestManager{dials: map[string]int{}}
	o.zm = &ZitiManager{logger: zap.NewNop()}
	o.zm.dialService = func(name string) (net.Conn, error) {
		o.mu.Lock()
		o.dials[name]++
		o.mu.Unlock()
		return net.Dial("tcp", addr)
	}
	t.Cleanup(o.zm.Close)
	return o
}

func (o *overlayTestManager) dialCount(name string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.dials[name]
}

// overlayGet is one request to the application through the overlay transport
// for service name, read to the end so its connection returns to the pool.
func overlayGet(t *testing.T, zm *ZitiManager, name string) (int, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://app.example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := zm.ZitiTransport(name).RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, nil
}

// C2: the overlay transport is pooled per service. Two requests to one service
// share one dialled connection; another service dials its own; after the pools
// are closed (as Reconnect does) the next request dials again.
func TestAppHostOverlayTransportIsPooledPerService(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(up.Close)
	addr := up.Listener.Addr().String()
	o := newOverlayTestManager(t, addr)

	for i := 0; i < 2; i++ {
		if status, err := overlayGet(t, o.zm, "svc-a"); err != nil || status != http.StatusOK {
			t.Fatalf("request %d to svc-a: status %d, err %v", i+1, status, err)
		}
	}
	if n := o.dialCount("svc-a"); n != 1 {
		t.Errorf("two requests to one service dialled %d times, want 1 (the connection is pooled)", n)
	}

	if status, err := overlayGet(t, o.zm, "svc-b"); err != nil || status != http.StatusOK {
		t.Fatalf("request to svc-b: status %d, err %v", status, err)
	}
	if n := o.dialCount("svc-b"); n != 1 {
		t.Errorf("a second service dialled %d times, want its own 1", n)
	}
	if n := o.dialCount("svc-a"); n != 1 {
		t.Errorf("svc-a was dialled again (%d) by a request to svc-b", n)
	}

	o.zm.closeTransports()
	if status, err := overlayGet(t, o.zm, "svc-a"); err != nil || status != http.StatusOK {
		t.Fatalf("request to svc-a after closeTransports: status %d, err %v", status, err)
	}
	if n := o.dialCount("svc-a"); n != 2 {
		t.Errorf("after closeTransports svc-a dialled %d times in total, want 2 (a fresh pool)", n)
	}
}

// C2: with no overlay context (before the SDK is up, or while Reconnect swaps
// it) a dial is an error, not a panic.
func TestAppHostOverlayDialWithoutAContextIsAnError(t *testing.T) {
	zm := &ZitiManager{logger: zap.NewNop()}
	t.Cleanup(zm.Close)
	if status, err := overlayGet(t, zm, "svc-a"); err == nil {
		t.Fatalf("a dial with no overlay context succeeded with status %d", status)
	}
}

// C1 A4 on the overlay: the wait for the first byte is bounded by
// appResponseHeaderTimeout. An application that answers in time is served; one
// slower than the limit gets a transport error, which the proxy answers 502.
func TestAppHostOverlayFirstByteWaitIsBounded(t *testing.T) {
	delay := make(chan time.Duration, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(<-delay)
		_, _ = io.WriteString(w, "late")
	}))
	t.Cleanup(up.Close)
	o := newOverlayTestManager(t, up.Listener.Addr().String())

	t.Run("answers within the limit", func(t *testing.T) {
		prev := appResponseHeaderTimeout
		appResponseHeaderTimeout = 3 * time.Second
		t.Cleanup(func() { appResponseHeaderTimeout = prev })
		delay <- 2 * time.Second
		if status, err := overlayGet(t, o.zm, "svc-first-ok"); err != nil || status != http.StatusOK {
			t.Fatalf("an answer after 2 s within a 3 s limit: status %d, err %v", status, err)
		}
	})

	t.Run("answers after the limit", func(t *testing.T) {
		prev := appResponseHeaderTimeout
		appResponseHeaderTimeout = 300 * time.Millisecond
		t.Cleanup(func() { appResponseHeaderTimeout = prev })
		delay <- 2 * time.Second
		if status, err := overlayGet(t, o.zm, "svc-first-late"); err == nil {
			t.Fatalf("an answer after 2 s past a 300 ms limit was served with status %d", status)
		}
	})
}

// C3 on the service's own paths: the listener built for application hosts
// accepts 32 KiB of headers, and its limit is the production one.
func TestApplyListenerLimitsRaisesTheHeaderLimit(t *testing.T) {
	o := server.HTTPOptions{}
	ApplyListenerLimits(&o)
	if o.MaxHeaderBytes < 32<<10 {
		t.Fatalf("MaxHeaderBytes = %d, want at least 32 KiB", o.MaxHeaderBytes)
	}
}
