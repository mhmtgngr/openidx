package access

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gin-gonic/gin"
)

// AN ANSWER THE APPLICATION DID NOT FINISH IS NOT DELIVERED AS A WHOLE ONE.
//
// ReverseProxy aborts such an answer by panicking with http.ErrAbortHandler.
// gin.Recovery used to recover that panic, and net/http then wrote the final
// chunk: the client read a truncated body as a complete 200.

const (
	abortCookieSecret = "cookie-value-that-stays-out-of-the-log"
	abortAuthSecret   = "credential-that-stays-out-of-the-log"
)

// brokenUpstream sends the headers and one chunk of a chunked answer. At /whole
// it ends the answer; anywhere else it closes the connection without doing so.
func brokenUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n" +
			"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n2000\r\n" + strings.Repeat("x", 0x2000) + "\r\n")
		if r.URL.Path == "/whole" {
			_, _ = buf.WriteString("0\r\n\r\n")
		}
		_ = buf.Flush()
	}))
	t.Cleanup(srv.Close)
	return srv
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureProcessLogs takes what gin's recovery and the standard logger write.
// Call it before the chain is built: gin.Recovery keeps the writer it saw then.
func captureProcessLogs(t *testing.T) *lockedBuffer {
	t.Helper()
	out := &lockedBuffer{}
	ginWas, logWas := gin.DefaultErrorWriter, log.Writer()
	gin.DefaultErrorWriter = out
	log.SetOutput(out)
	t.Cleanup(func() { gin.DefaultErrorWriter = ginWas; log.SetOutput(logWas) })
	return out
}

func TestABrokenApplicationAnswerDoesNotEndAsAWholeOne(t *testing.T) {
	logs := captureProcessLogs(t)
	p := newProxyFlow(t)
	up := brokenUpstream(t)
	host, _ := p.appHostRoute(t, "broken", up.URL, false)
	// A name the service's router proxies for itself, not an application host.
	internal := "broken-" + p.f.suffix
	id := p.f.seedProxyRoute(t, p.f.orgA, internal, up.URL)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET require_auth = false WHERE org_id = $1::uuid AND id = $2::uuid`,
		p.f.orgA, id); err != nil {
		t.Fatalf("open the route: %v", err)
	}

	h2 := httptest.NewUnstartedServer(p.srv.Config.Handler)
	h2.EnableHTTP2 = true
	h2.StartTLS()
	t.Cleanup(h2.Close)

	for _, proto := range []struct {
		name   string
		base   string
		client *http.Client
		major  int
	}{
		{"HTTP/1.1", p.srv.URL, p.client, 1},
		{"HTTP/2", h2.URL, h2.Client(), 2},
	} {
		for _, asked := range []struct{ name, host string }{{"application host", host}, {"service router", internal}} {
			t.Run(proto.name+" "+asked.name, func(t *testing.T) {
				get := func(path string) (int, error) {
					req, err := http.NewRequest(http.MethodGet, proto.base+path, nil)
					if err != nil {
						t.Fatal(err)
					}
					req.Host = asked.host
					req.Header.Set("Cookie", "app_session="+abortCookieSecret)
					req.Header.Set("Authorization", "Basic "+abortAuthSecret)
					resp, err := proto.client.Do(req)
					if err != nil {
						return 0, err
					}
					defer resp.Body.Close()
					if resp.ProtoMajor != proto.major || resp.StatusCode != http.StatusOK {
						t.Fatalf("%s: HTTP/%d %d, want HTTP/%d 200", path, resp.ProtoMajor, resp.StatusCode, proto.major)
					}
					body, err := io.ReadAll(resp.Body)
					return len(body), err
				}
				if n, err := get("/whole"); err != nil || n != 0x2000 {
					t.Errorf("a finished answer: %d bytes, %v; want %d and a clean end", n, err, 0x2000)
				}
				// An error from Do is as good: the client was not told the answer is whole.
				if n, err := get("/half"); err == nil {
					t.Errorf("an unfinished answer was read as whole (%d bytes)", n)
				}
			})
		}
	}
	for _, secret := range []string{abortCookieSecret, abortAuthSecret} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("the log of an aborted request holds %q:\n%s", secret, logs.String())
		}
	}
}
