package access

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// The handler cmd/access-service listens with: what it puts in front of an
// application, and whose word it takes for the client's address.
func TestTheBuiltApplicationChain(t *testing.T) {
	t.Setenv("OIDX_TRUSTED_PROXIES", "")
	t.Setenv("OIDX_EDGE_TRUSTED_CIDRS", "")
	p := newProxyFlow(t)
	// Set once the database is up: where the test starts one in a container,
	// the container client traces its own calls through the global provider.
	spans := tracetest.NewSpanRecorder()
	tracing := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	t.Cleanup(func() { otel.SetTracerProvider(tracing) })

	up := newRecordingUpstream(t)
	host, _ := p.appHostRoute(t, "built", up.srv.URL, false)
	core, logs := observer.New(zap.InfoLevel)
	admitted := 0
	h := p.svc.ApplicationHandler(http.NotFoundHandler(), zap.New(core), func(c *gin.Context) {
		admitted++
		if c.Request.URL.Path == "/panic" {
			panic("admission")
		}
		c.Next()
	})
	send := func(peer, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Host, req.RemoteAddr = host, peer
		req.Header.Set("X-Forwarded-For", "198.51.100.7")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	countedBefore := accessServiceRequestsCounted(t)
	sent := 0
	for peer, want := range map[string]string{
		"127.0.0.1:4444":   "198.51.100.7", // a trusted hop's word is taken
		"203.0.113.9:4444": "203.0.113.9",  // a client's own is not
	} {
		if w := send(peer, "/"); w.Code != http.StatusOK || w.Body.String() != "upstream-ok" {
			t.Fatalf("from %s: %d %q, want the application", peer, w.Code, w.Body.String())
		}
		sent++
		if got := up.last(t).Header.Get("X-Forwarded-For"); got != want && !strings.HasPrefix(got, want+",") {
			t.Errorf("from %s the application was told the client is %q, want %s", peer, got, want)
		}
		if got := up.last(t).Header.Get("X-Forwarded-For"); want != "198.51.100.7" && strings.Contains(got, "198.51.100.7") {
			t.Errorf("a forged address reached the application: %q", got)
		}
	}
	if admitted != 2 {
		t.Errorf("admission saw %d requests, want 2", admitted)
	}
	// The request-metrics middleware counts every request the chain forwards:
	// the counter for the access service grew by the number sent.
	if grown := accessServiceRequestsCounted(t) - countedBefore; grown != float64(sent) {
		t.Errorf("the access service's request counter grew by %v, want %d (the requests sent)", grown, sent)
	}
	if n := logs.FilterMessage("Request completed").Len(); n != 2 {
		t.Errorf("the access log holds %d requests, want 2: %v", n, logs.All())
	}
	if n := len(spans.Ended()); n != 2 {
		t.Errorf("%d spans, want 2", n)
	}
	if w := send("127.0.0.1:4444", "/panic"); w.Code != http.StatusInternalServerError {
		t.Errorf("a panic in the chain: %d, want the recovery's 500", w.Code)
	}
}

// A recovery's dump of a panicking request holds none of its credentials.
func TestARecoveredPanicOnAnApplicationHostIsLoggedWithoutCredentials(t *testing.T) {
	logs := captureProcessLogs(t)
	mode := gin.Mode()
	gin.SetMode(gin.DebugMode) // the mode in which gin dumps the request
	t.Cleanup(func() { gin.SetMode(mode) })

	for _, scrub := range []bool{false, true} {
		engine := gin.New()
		engine.Use(gin.Recovery())
		if scrub {
			engine.Use(middleware.ScrubRequestOnPanic)
		}
		engine.GET("/", func(*gin.Context) { panic("boom") })
		req := httptest.NewRequest(http.MethodGet, "/?key=query-secret", nil)
		req.Header.Set("Cookie", "s=cookie-secret")
		req.Header.Set("X-Api-Key", "key-secret")
		before := len(logs.String())
		w := httptest.NewRecorder()
		engine.ServeHTTP(w, req)
		written := logs.String()[before:]
		if w.Code != http.StatusInternalServerError || !strings.Contains(written, "boom") {
			t.Fatalf("scrub=%v: %d, log %q", scrub, w.Code, written)
		}
		for _, secret := range []string{"cookie-secret", "key-secret", "query-secret"} {
			// Without the scrub the dump does hold them: the check can fail.
			if strings.Contains(written, secret) == scrub {
				t.Errorf("scrub=%v: %s in the log: %v", scrub, secret, !scrub)
			}
		}
	}
}

// accessServiceRequestsCounted is openidx_http_requests_total for the access
// service, summed over its method, path and status labels, from the default
// Prometheus gatherer that /metrics serves.
func accessServiceRequestsCounted(t *testing.T) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather the metrics: %v", err)
	}
	var total float64
	for _, mf := range families {
		if mf.GetName() != "openidx_http_requests_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "service" && lp.GetValue() == "access-service" {
					total += m.GetCounter().GetValue()
				}
			}
		}
	}
	return total
}
