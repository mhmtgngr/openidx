package access

// The chain cmd/access-service serves, and how an answer that broke off leaves
// it.

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/contrib/instrumentation/github.com/gin-gonic/gin/otelgin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logger"
	"github.com/openidx/openidx/internal/common/middleware"
)

// ApplicationHandler is the handler cmd/access-service listens with: service,
// the access service's router, and in front of the proxy on an application host
// the recovery, admission, tracing, access log and metrics middleware, with the
// trusted-proxy configuration applied. admission is the caller's because it is
// one bound for the whole process, shared with the service router.
func (s *Service) ApplicationHandler(service http.Handler, log *zap.Logger, admission gin.HandlerFunc) http.Handler {
	return s.HostHandler(service, log,
		gin.Recovery(),
		admission,
		otelgin.Middleware("access-service"),
		logger.GinMiddleware(log),
		middleware.PrometheusMetrics("access-service"))
}

// ANSWERS THAT BROKE OFF.
//
// When an application's answer cannot be finished, ReverseProxy panics with
// http.ErrAbortHandler so that net/http breaks the client's connection off
// instead of ending the answer. gin.Recovery recovers that panic, and net/http
// then ends the answer cleanly: a truncated download reads as a whole one. The
// panic is therefore held while the chain returns, past its recovery, access
// log and metrics, and raised again where only net/http is above.

type abortKey struct{}

// abortAfter breaks the connection off once next has returned, if a proxied
// answer broke off inside it.
func abortAfter(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aborted := new(bool)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), abortKey{}, aborted)))
		if *aborted {
			panic(http.ErrAbortHandler)
		}
	})
}

// deferAbort records that the request's answer broke off. It reports false for
// a request no abortAfter is above, whose panic has to go on as it is.
func deferAbort(ctx context.Context) bool {
	aborted, ok := ctx.Value(abortKey{}).(*bool)
	if ok {
		*aborted = true
	}
	return ok
}

// ScrubRequestOnPanic returns scrubRequestOnPanic for a router built outside
// this package: the access service's own (cmd/access-service). Mount it
// directly inside the recovery.
func ScrubRequestOnPanic() gin.HandlerFunc { return scrubRequestOnPanic }

// scrubRequestOnPanic empties what a recovery's dump of a panicking request
// would write of its credentials: the headers and the query. gin's recovery
// masks Authorization alone, and dumps the request for a broken connection and
// in debug mode. The panic goes on unchanged.
func scrubRequestOnPanic(c *gin.Context) {
	returned := false
	defer func() {
		if !returned {
			clear(c.Request.Header)
			c.Request.RequestURI, c.Request.URL.RawQuery = "", ""
		}
	}()
	c.Next()
	returned = true
}
