package access

// Limits and streaming on application hosts (design slice 3b).
//
// The access service's server sets one read timeout, one write timeout and one
// header limit for every route. An application's traffic needs different
// bounds: a long upload, a stream that is silent for minutes, an application
// that thinks for a while before its first byte, and headers larger than the
// service's own. This file holds those bounds for the application chain and
// the header limit the service's own paths keep.
//
// None of these is a total duration. A stream that keeps moving is never cut
// by them; a peer that stops moving is cut after appIdleIOTimeout.

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/server"
)

// appIdleIOTimeout bounds how long one read of a request body, or one write to
// a client, may wait for the other side. It is an idle bound, re-armed for each
// read and each write: a stream that keeps moving is not cut by it.
var appIdleIOTimeout = 60 * time.Second

// appResponseHeaderTimeout bounds the wait for an application's first response
// header, on the direct and the overlay transport alike.
var appResponseHeaderTimeout = 5 * time.Minute

// appHostHeaderLimit is the listener's request header limit: it admits 32 KiB
// of headers on every route, and the service's own paths are held to
// ownRequestHeaderLimit by limitOwnRequestHeaders.
const appHostHeaderLimit = 64 << 10

// ownRequestHeaderLimit is the header size the service's own paths accept: the
// 16 KiB the listener has always allowed, plus the 4 KiB net/http adds on top.
const ownRequestHeaderLimit = 20 << 10

// ApplyListenerLimits sets the listener options an access service needs for
// application hosts. cmd/access-service calls it before server.NewHTTP, so that
// the header limit a test drives is the production one.
func ApplyListenerLimits(o *server.HTTPOptions) {
	o.MaxHeaderBytes = appHostHeaderLimit
}

// appStreamLimits is the first middleware of the application chain. The server's
// read and write timeouts cover the whole request, so they are replaced for
// this request by idle bounds: the request body is read under a read deadline
// that is re-armed for every read, and the response is written under a write
// deadline re-armed for every write. Between writes the write deadline is off,
// so a silent stream (an event stream, a WebSocket that is not yet upgraded) is
// not cut. When the handler returns, net/http still has to flush what is
// buffered, so the write bound is armed once more for that. Upgraded
// connections have their deadlines cleared by net/http.
//
// A connection that is cut (live_connections.go) is broken off through the same
// deadlines, and none of the above moves them afterwards: see appDeadlines.
func appStreamLimits(c *gin.Context) {
	d := &appDeadlines{ctx: c.Request.Context(), rc: http.NewResponseController(c.Writer)}
	c.Set(appDeadlinesKey, d)
	// The server armed its write timeout when the request started; the
	// response is bounded per write from here.
	_ = d.rc.SetWriteDeadline(time.Time{})
	if body := c.Request.Body; body != nil && body != http.NoBody {
		c.Request.Body = &idleReadBody{ReadCloser: body, d: d}
	}
	w := &idleWriter{ResponseWriter: c.Writer, d: d}
	c.Writer = w
	c.Next()
	if !w.hijacked {
		d.armWrite()
	}
}

// appDeadlinesKey is where the gin context of an application request holds its
// appDeadlines.
const appDeadlinesKey = "access.app_deadlines"

// appDeadlines sets the client connection's deadlines for one application
// request. They have two writers: the idle bounds, from the handler's goroutine,
// and a cut, from its own. A cut's deadline is final. A later idle bound would
// move it, and net/http would then end an aborted chunked answer cleanly, which
// the client reads as a whole one.
type appDeadlines struct {
	// ctx is the request's own context: once it is done, no deadline is set.
	ctx context.Context
	rc  *http.ResponseController

	mu                    sync.Mutex
	readsOver, writesOver bool
}

func (d *appDeadlines) armRead() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.readsOver && d.ctx.Err() == nil {
		_ = d.rc.SetReadDeadline(time.Now().Add(appIdleIOTimeout))
	}
}

func (d *appDeadlines) armWrite() { d.setWrite(time.Now().Add(appIdleIOTimeout)) }

func (d *appDeadlines) disarmWrite() { d.setWrite(time.Time{}) }

func (d *appDeadlines) setWrite(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.writesOver && d.ctx.Err() == nil {
		_ = d.rc.SetWriteDeadline(t)
	}
}

// breakReads ends the reading of the request for good.
func (d *appDeadlines) breakReads() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.readsOver = true
	_ = d.rc.SetReadDeadline(time.Now())
}

// breakWrites ends the writing of the response for good.
func (d *appDeadlines) breakWrites() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writesOver = true
	_ = d.rc.SetWriteDeadline(time.Now())
}

// idleReadBody re-arms the read deadline of the connection for each read of the
// request body. Once a read has failed, the end of the body included, none is
// set: net/http then reads the connection itself to notice a client leaving, and
// a deadline would cancel the request while the application is still answering.
type idleReadBody struct {
	io.ReadCloser
	d *appDeadlines
	// ended is set by the first read that returns an error, io.EOF included.
	ended bool
}

func (b *idleReadBody) Read(p []byte) (int, error) {
	if !b.ended {
		b.d.armRead()
	}
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.ended = true
	}
	return n, err
}

// idleWriter bounds each write to the client by appIdleIOTimeout and clears the
// bound when the write returns. It embeds the gin writer, so the rest of the
// interface is the writer's own; Hijack (WebSocket upgrades) is noted, because
// a hijacked connection's deadlines are no longer this request's.
type idleWriter struct {
	gin.ResponseWriter
	d *appDeadlines

	hijacked bool
}

func (w *idleWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := w.ResponseWriter.Hijack()
	if err == nil {
		w.hijacked = true
	}
	return conn, rw, err
}

func (w *idleWriter) Write(p []byte) (int, error) {
	w.d.armWrite()
	defer w.d.disarmWrite()
	return w.ResponseWriter.Write(p)
}

func (w *idleWriter) WriteString(s string) (int, error) {
	w.d.armWrite()
	defer w.d.disarmWrite()
	return w.ResponseWriter.WriteString(s)
}

func (w *idleWriter) Flush() {
	w.d.armWrite()
	defer w.d.disarmWrite()
	w.ResponseWriter.Flush()
}

// Unwrap lets http.NewResponseController reach the connection's own writer.
func (w *idleWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// limitOwnRequestHeaders answers 431 to a request whose headers exceed what the
// service's own paths accept, before any of its handlers runs. It wraps the
// service's handler in HostHandler, so it covers the service's own hosts, the
// names it answers on, and /access/.auth/ on an application host.
func limitOwnRequestHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requestHeaderBytes(r) > ownRequestHeaderLimit {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
			_, _ = w.Write([]byte(`{"error":"request headers too large"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requestHeaderBytes is the size of a request's line and headers, counted the
// way the wire carries them: names, values and their separators.
func requestHeaderBytes(r *http.Request) int {
	n := len(r.Method) + len(r.RequestURI) + len(" HTTP/1.1\r\n")
	n += len("Host: ") + len(r.Host) + len("\r\n")
	for name, values := range r.Header {
		for _, v := range values {
			n += len(name) + len(": ") + len(v) + len("\r\n")
		}
	}
	return n
}

// appTransport is the transport an application's upstream is reached through,
// on the direct path: the guard's transport with the first-byte limit.
func appTransport() http.RoundTripper {
	return publishOutbound().TransportWithResponseHeaderTimeout(appResponseHeaderTimeout)
}
