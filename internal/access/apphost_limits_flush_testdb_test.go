package access

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// postBody is one POST of a short body on host, read to the end.
func (p *proxyFlow) postBody(t *testing.T, host, path, cookie string) (*http.Response, string, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, p.srv.URL+path, strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Origin", "https://"+host)
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp, string(b), err
}

// The read bound is on the request body only. Once the body has ended, neither
// a silent stream nor a slow first byte, both longer than the bound, is cut by
// it.
func TestAPostWhoseAnswerIsSlowerThanTheIdleBoundIsNotCut(t *testing.T) {
	p := newProxyFlow(t)
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		// An answer sent at once can overtake the transport's last read of the
		// body, which net/http then finds closed. That is not the bound under
		// test here.
		time.Sleep(200 * time.Millisecond)
		if r.URL.Path == "/slow" {
			time.Sleep(3 * time.Second)
			_, _ = io.WriteString(w, "late")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(3 * time.Second)
		_, _ = io.WriteString(w, "data: two\n\n")
	})
	host, cookie := p.signedInRoute(t, "post-answer", up)
	lowerAppLimits(t, time.Second, 5*time.Minute)
	p.restartListener(t, 30*time.Second, 30*time.Second, false)

	t.Run("an event stream with a silent gap", func(t *testing.T) {
		resp, body, err := p.postBody(t, host, "/events", cookie)
		if err != nil || resp.StatusCode != http.StatusOK ||
			!strings.Contains(body, "data: one") || !strings.Contains(body, "data: two") {
			t.Fatalf("the stream after a POST: %v, body %q", err, body)
		}
	})
	t.Run("a first byte after the bound", func(t *testing.T) {
		resp, body, err := p.postBody(t, host, "/slow", cookie)
		if err != nil || resp.StatusCode != http.StatusOK || body != "late" {
			t.Fatalf("a slow answer to a POST: %v %v %q", resp, err, body)
		}
	})
}

// A response small enough to stay buffered until the handler returns is flushed
// by net/http afterwards. That flush is bounded too: an HTTP/2 client that
// gives no flow-control window gets its stream reset.
func TestABufferedAnswerToAZeroWindowHTTP2ClientIsReset(t *testing.T) {
	p := newProxyFlow(t)
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "small")
	})
	host, cookie := p.signedInRoute(t, "zero-window", up)
	lowerAppLimits(t, time.Second, 5*time.Minute)
	p.restartListener(t, 30*time.Second, 30*time.Second, true)

	conn, err := tls.Dial("tcp", p.srv.Listener.Addr().String(),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{http2.NextProtoTLS}}) //nolint:gosec // the test server's own certificate
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := io.WriteString(conn, http2.ClientPreface); err != nil {
		t.Fatal(err)
	}
	fr := http2.NewFramer(conn, conn)
	if err := fr.WriteSettings(http2.Setting{ID: http2.SettingInitialWindowSize, Val: 0}); err != nil {
		t.Fatal(err)
	}
	var block bytes.Buffer
	enc := hpack.NewEncoder(&block)
	for _, f := range [][2]string{
		{":method", "GET"}, {":scheme", "https"}, {":authority", host}, {":path", "/"}, {"cookie", cookie},
	} {
		if err := enc.WriteField(hpack.HeaderField{Name: f[0], Value: f[1]}); err != nil {
			t.Fatal(err)
		}
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: block.Bytes(), EndStream: true, EndHeaders: true}); err != nil {
		t.Fatal(err)
	}
	for {
		f, err := fr.ReadFrame()
		if err != nil {
			t.Fatalf("the stream was not reset: %v", err)
		}
		switch f := f.(type) {
		case *http2.SettingsFrame:
			if !f.IsAck() {
				_ = fr.WriteSettingsAck()
			}
		case *http2.RSTStreamFrame:
			return
		}
	}
}

// The same over HTTP/1.1: a client that pipelines requests and reads no answer
// is disconnected, although each answer is flushed after its handler returns.
func TestAClientThatPipelinesAndNeverReadsIsDisconnected(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, _ := p.signedInRoute(t, "pipeline", up.srv.URL)
	lowerAppLimits(t, time.Second, 5*time.Minute)

	closed := make(chan struct{}, 1)
	h := p.srv.Config.Handler
	ns := httptest.NewUnstartedServer(h)
	ns.Config.WriteTimeout = 30 * time.Second
	ns.Config.ConnState = func(c net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			_ = c.(*net.TCPConn).SetWriteBuffer(4 << 10)
		case http.StateClosed:
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	ns.Start()
	t.Cleanup(ns.Close)

	conn, err := net.Dial("tcp", ns.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.(*net.TCPConn).SetReadBuffer(4 << 10)
	go func() {
		// Unauthenticated, not a navigation: a small 401 each.
		one := "GET /x HTTP/1.1\r\nHost: " + host + "\r\nAccept: application/json\r\n\r\n"
		_, _ = io.WriteString(conn, strings.Repeat(one, 2000))
	}()
	select {
	case <-closed:
	case <-time.After(20 * time.Second):
		t.Fatal("the connection of a client that never reads was not closed")
	}
}
