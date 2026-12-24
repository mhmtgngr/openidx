package access

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/server"
)

// lowerAppLimits sets the application-host limits for one test and restores
// them when it ends.
func lowerAppLimits(t *testing.T, idle, header time.Duration) {
	t.Helper()
	prevIdle, prevHeader := appIdleIOTimeout, appResponseHeaderTimeout
	appIdleIOTimeout, appResponseHeaderTimeout = idle, header
	t.Cleanup(func() { appIdleIOTimeout, appResponseHeaderTimeout = prevIdle, prevHeader })
}

// restartListener serves the proxy again on a listener built the way
// cmd/access-service builds it: server.NewHTTP with ApplyListenerLimits. The
// server-wide read and write timeouts are the given ones, which the
// application chain's per-request limits must override. tls serves HTTP/2
// over TLS, as a client of the edge would see it.
func (p *proxyFlow) restartListener(t *testing.T, readTimeout, writeTimeout time.Duration, tls bool) {
	t.Helper()
	h := p.srv.Config.Handler
	p.srv.Close()
	o := server.HTTPOptions{Handler: h, ReadTimeout: readTimeout, WriteTimeout: writeTimeout}
	ApplyListenerLimits(&o)
	ns := httptest.NewUnstartedServer(h)
	ns.Config = server.NewHTTP(o)
	if tls {
		ns.EnableHTTP2 = true
		ns.StartTLS()
	} else {
		ns.Start()
	}
	p.srv = ns
	t.Cleanup(ns.Close)
}

// scriptedUpstream is an application that answers with h.
func scriptedUpstream(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

// signedInRoute is a route on a fresh application host whose user has signed
// in: the host, the route's id and the proxy session's cookie.
func (p *proxyFlow) signedInRoute(t *testing.T, name, upstream string) (host, cookie string) {
	t.Helper()
	host = p.routeHost(name)
	p.f.seedProxyRoute(t, p.f.orgA, host, upstream)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, host, "/")
	return host, signedIn(session)
}

// streamGET is one GET of path on host with the given cookie, read to the end.
func (p *proxyFlow) streamGET(t *testing.T, c *http.Client, base, host, path, cookie string) (*http.Response, string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, base+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// C1 A1: an upload that trickles past the server's read timeout arrives whole.
// The bound is on the idle gap between reads, not on the whole upload.
func TestAnUploadThatTricklesPastTheServersReadTimeoutArrivesWhole(t *testing.T) {
	p := newProxyFlow(t)
	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		done <- result{n, err}
		_, _ = fmt.Fprint(w, n)
	})
	host, cookie := p.signedInRoute(t, "upload", up)
	lowerAppLimits(t, 2*time.Second, 5*time.Minute)
	p.restartListener(t, time.Second, 30*time.Second, false)

	pr, pw := io.Pipe()
	go func() {
		for i := 0; i < 10; i++ {
			if _, err := pw.Write(make([]byte, 1024)); err != nil {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
		_ = pw.Close()
	}()
	req, err := http.NewRequest(http.MethodPost, p.srv.URL+"/upload", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Origin", "https://"+host)
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "10240" {
		t.Fatalf("upload answered %d %q, want 200 and 10240 bytes", resp.StatusCode, body)
	}
	if r := <-done; r.err != nil || r.n != 10240 {
		t.Fatalf("the application read %d bytes, error %v; want 10240 and none", r.n, r.err)
	}
}

// C1 A1, refused side: an upload that stalls longer than the idle bound is
// cut, and the application sees the cut as a read error.
func TestAnUploadThatStallsPastTheIdleBoundIsCut(t *testing.T) {
	p := newProxyFlow(t)
	type result struct {
		n   int64
		err error
	}
	done := make(chan result, 1)
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		done <- result{n, err}
	})
	host, cookie := p.signedInRoute(t, "stall", up)
	lowerAppLimits(t, 500*time.Millisecond, 5*time.Minute)
	// The server's own read timeout is long, so only the idle bound can cut.
	p.restartListener(t, 30*time.Second, 30*time.Second, false)

	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(make([]byte, 1024))
		time.Sleep(2 * time.Second)
		_, _ = pw.Write(make([]byte, 1024))
		_ = pw.Close()
	}()
	req, err := http.NewRequest(http.MethodPost, p.srv.URL+"/upload", pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Origin", "https://"+host)
	if resp, err := p.client.Do(req); err == nil {
		resp.Body.Close()
	}
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatalf("the application read the whole stalled upload (%d bytes) without an error", r.n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the application never saw the upload end")
	}
}

// C1 A2: an event stream with a silent gap longer than the server's write
// timeout delivers both events, over HTTP/1.1 and over HTTP/2 on TLS.
func TestAnEventStreamWithASilentGapPastTheServersWriteTimeoutArrivesWhole(t *testing.T) {
	for _, tc := range []struct {
		name string
		tls  bool
	}{{"HTTP/1.1", false}, {"HTTP/2 over TLS", true}} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxyFlow(t)
			up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "data: one\n\n")
				w.(http.Flusher).Flush()
				time.Sleep(3 * time.Second)
				_, _ = io.WriteString(w, "data: two\n\n")
			})
			host, cookie := p.signedInRoute(t, "events", up)
			lowerAppLimits(t, time.Second, 5*time.Minute)
			p.restartListener(t, 30*time.Second, time.Second, tc.tls)

			resp, body, err := p.streamGET(t, p.srv.Client(), p.srv.URL, host, "/events", cookie)
			if err != nil {
				t.Fatalf("the stream ended with %v after %q", err, body)
			}
			if tc.tls && resp.ProtoMajor != 2 {
				t.Fatalf("the stream was served over HTTP/%d, want HTTP/2", resp.ProtoMajor)
			}
			if !strings.Contains(body, "data: one") || !strings.Contains(body, "data: two") {
				t.Fatalf("the stream delivered %q, want both events", body)
			}
		})
	}
}

// C1 A2, refused side: a client that stops reading a large response is cut
// within the idle bound; the application's writes fail.
func TestAClientThatStopsReadingAStreamIsCutWithinTheIdleBound(t *testing.T) {
	p := newProxyFlow(t)
	done := make(chan error, 1)
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 64<<10)
		for i := 0; i < 1024; i++ {
			if _, err := w.Write(chunk); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	})
	host, cookie := p.signedInRoute(t, "slow-reader", up)
	lowerAppLimits(t, 500*time.Millisecond, 5*time.Minute)
	p.restartListener(t, 30*time.Second, 30*time.Second, false)

	req, err := http.NewRequest(http.MethodGet, p.srv.URL+"/big", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Cookie", cookie)
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the application wrote 64 MiB to a client that never read, without an error")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the application's writes to a client that stopped reading were not cut")
	}
}

// C1 A4 on the direct transport: an application that answers after 2 s is
// served through a server whose write timeout is 1 s; one slower than the
// first-byte limit gets 502.
func TestAnApplicationsFirstByteIsBoundedNotTheServersWriteTimeout(t *testing.T) {
	p := newProxyFlow(t)
	delay := make(chan time.Duration, 2)
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(<-delay)
		_, _ = io.WriteString(w, "late")
	})
	host, cookie := p.signedInRoute(t, "first-byte", up)
	lowerAppLimits(t, time.Minute, 5*time.Minute)
	p.restartListener(t, 30*time.Second, time.Second, false)

	t.Run("answers within the first-byte limit", func(t *testing.T) {
		delay <- 2 * time.Second
		resp, body, err := p.streamGET(t, p.client, p.srv.URL, host, "/slow", cookie)
		if err != nil || resp.StatusCode != http.StatusOK || body != "late" {
			t.Fatalf("an answer after 2 s: %v %v %q", resp, err, body)
		}
	})

	t.Run("answers after the first-byte limit", func(t *testing.T) {
		// The server's own write timeout is long here, so only the first-byte
		// limit can refuse the answer.
		lowerAppLimits(t, time.Minute, 300*time.Millisecond)
		p.restartListener(t, 30*time.Second, 30*time.Second, false)
		delay <- 2 * time.Second
		resp, _, err := p.streamGET(t, p.client, p.srv.URL, host, "/slow", cookie)
		if err == nil && resp.StatusCode == http.StatusOK {
			t.Fatal("an answer after 2 s past a 300 ms first-byte limit was served")
		}
	})
}

// C1 A3: a WebSocket that is silent for longer than every limit still echoes.
// The upgraded connection is not subject to the server's deadlines.
func TestAWebSocketSilentForLongerThanTheLimitsStillEchoes(t *testing.T) {
	p := newProxyFlow(t)
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		time.Sleep(3 * time.Second)
		buf := make([]byte, 4)
		if _, err := io.ReadFull(rw, buf); err == nil {
			_, _ = rw.Write(buf)
			_ = rw.Flush()
		}
	})
	host, cookie := p.signedInRoute(t, "socket", up)
	lowerAppLimits(t, 500*time.Millisecond, 500*time.Millisecond)
	p.restartListener(t, time.Second, time.Second, false)

	conn, err := net.Dial("tcp", p.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET /socket HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCookie: %s\r\n\r\n", host, cookie)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("the upgrade answer: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("the upgrade answered %d, want 101", resp.StatusCode)
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("the echo after a 3 s silence: %q, %v", buf, err)
	}
}

// C1 A3, refused side: the service's own paths keep the server's write timeout,
// so a slow answer there is cut. (The application chain does not reach them.)
func TestServiceRoutesKeepTheServersWriteTimeout(t *testing.T) {
	svc := &Service{logger: zap.NewNop()}
	slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		time.Sleep(2 * time.Second)
		_, _ = io.WriteString(w, "second")
	})
	ns := httptest.NewUnstartedServer(svc.HostHandler(slow, nil))
	ns.Config.WriteTimeout = time.Second
	ns.Start()
	t.Cleanup(ns.Close)

	req, err := http.NewRequest(http.MethodGet, ns.URL+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "access-service"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err == nil && string(body) == "firstsecond" {
		t.Fatal("a service route answered past the server's write timeout")
	}
}

// paddedHeaders is n request headers of size bytes each.
func paddedHeaders(n, size int) http.Header {
	h := http.Header{}
	for i := 0; i < n; i++ {
		h.Set(fmt.Sprintf("X-Pad-%d", i), strings.Repeat("a", size))
	}
	return h
}

// C3 A5, allowed side: an application host passes a request of 32 KiB of
// headers to the application, which receives every header.
func TestAnApplicationReceivesARequestOfThirtyTwoKiBOfHeaders(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, cookie := p.signedInRoute(t, "headers", up.srv.URL)
	p.restartListener(t, 30*time.Second, 30*time.Second, false)

	h := paddedHeaders(8, 4096)
	h.Set("Cookie", cookie)
	resp, body := p.send(t, http.MethodGet, host, "/", h, "")
	if resp.StatusCode != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("32 KiB of headers answered %d %q", resp.StatusCode, body)
	}
	seen := up.last(t)
	for i := 0; i < 8; i++ {
		if got := len(seen.Header.Get(fmt.Sprintf("X-Pad-%d", i))); got != 4096 {
			t.Fatalf("the application received header X-Pad-%d of %d bytes, want 4096", i, got)
		}
	}
}

// C3 A5, refused side: 70 KiB of headers is answered 431 by the listener and
// never reaches the application.
func TestAnApplicationHostRefusesSeventyKiBOfHeaders(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, cookie := p.signedInRoute(t, "too-big", up.srv.URL)
	p.restartListener(t, 30*time.Second, 30*time.Second, false)
	before := up.count()

	h := paddedHeaders(18, 4096)
	h.Set("Cookie", cookie)
	resp, _ := p.send(t, http.MethodGet, host, "/", h, "")
	if resp.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("70 KiB of headers answered %d, want 431", resp.StatusCode)
	}
	if up.count() != before {
		t.Fatal("a request over the header limit reached the application")
	}
}

// C3, the service's own paths keep their ceiling: 32 KiB is refused with 431
// before any handler of the service runs, and a request of 4 KiB is not.
func TestTheServicesOwnPathsKeepTheirHeaderCeiling(t *testing.T) {
	p := newProxyFlow(t)
	p.restartListener(t, 30*time.Second, 30*time.Second, false)

	for _, path := range []string{"/access/.auth/session", "/api/v1/access/routes"} {
		t.Run(path, func(t *testing.T) {
			small, _ := p.send(t, http.MethodGet, p.ownHost, path, paddedHeaders(1, 4096), "")
			if small.StatusCode == http.StatusRequestHeaderFieldsTooLarge {
				t.Fatalf("4 KiB of headers on %s answered 431", path)
			}
			big, body := p.send(t, http.MethodGet, p.ownHost, path, paddedHeaders(8, 4096), "")
			if big.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
				t.Fatalf("32 KiB of headers on %s answered %d %q, want 431", path, big.StatusCode, body)
			}
		})
	}
}
