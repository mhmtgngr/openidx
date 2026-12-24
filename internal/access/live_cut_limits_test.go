package access

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// A CUT STAYS A CUT UNDER THE APPLICATION CHAIN'S IDLE BOUNDS. They move the
// same deadlines the cut breaks the response with, and net/http ends a chunked
// answer cleanly when the handler returns under a deadline moved back.

// deadlineRecorder is a response writer that keeps the deadlines set on it.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	read, write time.Time
}

func (r *deadlineRecorder) SetReadDeadline(t time.Time) error  { r.read = t; return nil }
func (r *deadlineRecorder) SetWriteDeadline(t time.Time) error { r.write = t; return nil }

func cutForTest(c *gin.Context) {
	lc := &liveConn{controller: http.NewResponseController(c.Writer), cancel: func(error) {}, sent: true}
	if d, ok := c.Get(appDeadlinesKey); ok {
		lc.deadlines, _ = d.(*appDeadlines)
	}
	lc.cut(cutRouteClosed)
}

func TestNothingMovesTheDeadlinesOfACutApplicationRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	app := gin.New()
	app.Use(appStreamLimits)
	app.NoRoute(func(c *gin.Context) {
		cutForTest(c)
		// What may still run on the handler's goroutine after the cut.
		_, _ = c.Writer.Write([]byte("late"))
		c.Writer.Flush()
		_, _ = c.Request.Body.Read(make([]byte, 1))
	})
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", http.NoBody))
	for name, deadline := range map[string]time.Time{"read": rec.read, "write": rec.write} {
		if deadline.IsZero() || deadline.After(time.Now()) {
			t.Errorf("the %s deadline of a cut request is %v, want one already past", name, deadline)
		}
	}
}

func TestACutAnswerIsAbortedThroughTheApplicationChain(t *testing.T) {
	gin.SetMode(gin.TestMode)
	app := gin.New()
	app.Use(appStreamLimits, gin.RecoveryWithWriter(io.Discard))
	app.NoRoute(func(c *gin.Context) {
		_, _ = c.Writer.WriteString("part")
		c.Writer.Flush()
		// Wait for the client to have the part, then cut and abort, as
		// ReverseProxy does with a body it cannot finish.
		select {
		case <-c.Request.Context().Done():
		case <-time.After(50 * time.Millisecond):
		}
		cutForTest(c)
		panic(http.ErrAbortHandler)
	})

	for _, protocol := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(protocol, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(app)
			if protocol == "HTTP/2.0" {
				srv.EnableHTTP2 = true
				srv.StartTLS()
			} else {
				srv.Start()
			}
			defer srv.Close()
			// Repeated: whether net/http notices the cut's read deadline before
			// the handler returns is a race.
			for i := 0; i < 20; i++ {
				ctx, cancel := context.WithTimeout(context.Background(), cutDeadline)
				req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
				resp, err := srv.Client().Do(req)
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				if resp.Proto != protocol {
					t.Errorf("served over %s, want %s", resp.Proto, protocol)
				}
				_, err = io.ReadAll(bufio.NewReader(resp.Body))
				if err == nil || ctx.Err() != nil {
					t.Errorf("attempt %d: the cut answer was not aborted: %v", i, err)
				}
				resp.Body.Close()
				cancel()
				if t.Failed() {
					return
				}
			}
		})
	}
}
