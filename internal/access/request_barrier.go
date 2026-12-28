package access

// THE CROSS-APPLICATION REQUEST BARRIER (design slice 5).
//
// Published applications are sibling hosts of one another, so to a browser a
// page of one is "same-site" with the next and sends the next one's Lax session
// cookie with its fetches, form posts, frames and WebSockets. Every request
// that carries the proxy's session cookie is judged here, before the session is
// read and before anything reaches the application.
//
// ACCESS_REQUEST_BARRIER=observe (the default) records what enforcing would
// refuse and refuses only what the origin check (CSRFProtection) already did;
// enforce refuses. On application hosts this is the one judge: the CSRF
// middleware is not on their chain, because it knows nothing of the origins a
// route names.
//
// What it does not stop: a top-level GET from anywhere, and, in a browser that
// sends no Fetch Metadata, any GET that is not a WebSocket. It is not applied
// to forward-auth (/api/v1/access/auth/decide).

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/appaccess"
	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/middleware"
)

const barrierEnforce = "enforce"

// Why the barrier would refuse a request. They label the counter and the audit
// record, so the set is fixed.
const (
	barrierSameSite      = "same_site"      // Sec-Fetch-Site: same-site
	barrierCrossSite     = "cross_site"     // Sec-Fetch-Site: cross-site
	barrierUnknownSite   = "unknown_site"   // another Sec-Fetch-Site value
	barrierForeignOrigin = "foreign_origin" // no Fetch Metadata; another origin
	barrierNoOrigin      = "no_origin"      // no Fetch Metadata, Origin or Referer
)

var requestBarrierTotal = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "openidx_access_request_barrier_total",
	Help: "Requests with the proxy session cookie that the cross-application barrier refused (mode=enforce), " +
		"or that enforcing would refuse (mode=observe).",
}, []string{"mode", "reason"})

// barrierVerdict is the rule. ownHost is the host the browser addressed, secure
// whether it did so over TLS, and named the route's cors_allowed_origins.
//
//  1. Sec-Fetch-Site same-origin or none passes.
//  2. Any other value passes only for a top-level GET navigation, or with an
//     Origin that is exactly a named one.
//  3. Without Sec-Fetch-Site, an unsafe method or a WebSocket upgrade passes
//     only when Origin, or without it Referer, is the application's own origin
//     or a named one; a GET passes.
func barrierVerdict(r *http.Request, ownHost string, secure bool, named []string) (ok bool, reason string) {
	websocket := isWebSocketUpgrade(r)
	origins := r.Header.Values("Origin")
	namedOrigin := len(origins) == 1 && isNamedOrigin(origins[0], named)

	if site := r.Header.Values("Sec-Fetch-Site"); len(site) > 0 {
		if len(site) == 1 && (site[0] == "same-origin" || site[0] == "none") {
			return true, ""
		}
		if namedOrigin {
			return true, ""
		}
		if r.Method == http.MethodGet && !websocket &&
			r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document" {
			return true, ""
		}
		switch site[0] {
		case "same-site":
			return false, barrierSameSite
		case "cross-site":
			return false, barrierCrossSite
		}
		return false, barrierUnknownSite
	}

	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		if !websocket {
			return true, ""
		}
	}
	switch {
	case len(origins) > 1:
		return false, barrierForeignOrigin
	case len(origins) == 1:
		if namedOrigin || ownOrigin(origins[0], ownHost, secure) {
			return true, ""
		}
		return false, barrierForeignOrigin
	}
	referer := r.Header.Get("Referer")
	if referer == "" {
		return false, barrierNoOrigin
	}
	if u, err := url.Parse(referer); err == nil &&
		(ownOrigin(referer, ownHost, secure) || isNamedOrigin(u.Scheme+"://"+u.Host, named)) {
		return true, ""
	}
	return false, barrierForeignOrigin
}

func isWebSocketUpgrade(r *http.Request) bool {
	for _, value := range r.Header.Values("Upgrade") {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "websocket") {
				return true
			}
		}
	}
	return false
}

// isNamedOrigin reports whether origin is one of the listed ones: the same
// scheme, host and port. There is no wildcard, "null" is never one, and an
// entry that is not an origin names nothing.
func isNamedOrigin(origin string, named []string) bool {
	want := canonicalOrigin(origin)
	if want == "" {
		return false
	}
	for _, listed := range named {
		if canonicalOrigin(strings.TrimSuffix(strings.TrimSpace(listed), "/")) == want {
			return true
		}
	}
	return false
}

// canonicalOrigin is scheme://host[:port] in lower case without a default port,
// or "" for a value that is not an origin.
func canonicalOrigin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || strings.Contains(u.Host, "*") ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	defaultPort := ":443"
	if u.Scheme == "http" {
		defaultPort = ":80"
	}
	return u.Scheme + "://" + strings.TrimSuffix(strings.ToLower(u.Host), defaultPort)
}

// carriesGateSession reports whether r has a proxy session cookie, under either
// of its names and whether or not it is a session.
func carriesGateSession(r *http.Request) bool {
	for _, name := range gatecookie.ProxySessionNames() {
		if _, err := r.Cookie(name); err == nil {
			return true
		}
	}
	return false
}

// requestBarrier judges a request for route (nil for a host no route serves)
// and records what it would refuse. false means it has answered 403. ctx is the
// route's organization, under which the record is written.
func (s *Service) requestBarrier(c *gin.Context, ctx context.Context, route *ProxyRoute) (allowed bool) {
	if !carriesGateSession(c.Request) {
		return true
	}
	var named []string
	routeID := ""
	if route != nil {
		named, routeID = route.CORSAllowedOrigins, route.ID
	}
	ok, reason := barrierVerdict(c.Request, s.browserHost(c), sessionCookieSecure(c, s.config), named)
	if ok {
		return true
	}

	mode, refusal := "observe", ""
	if strings.EqualFold(strings.TrimSpace(s.config.AccessRequestBarrier), barrierEnforce) {
		mode, refusal = barrierEnforce, "cross-application request blocked"
	} else if s.config.CSRFEnabled {
		// Observing is never weaker than the origin check was.
		if refused, message := middleware.CrossOriginWrite(c.Request, s.config.CSRFTrustedDomain); refused {
			refusal = message
		}
	}
	s.recordBarrier(c, ctx, routeID, mode, reason, refusal != "")
	if refusal == "" {
		return true
	}
	s.refuse(c, http.StatusForbidden, refusedOtherSite, gin.H{"error": refusal})
	return false
}

// recordBarrier writes down a request the barrier refused, or would have under
// enforce: a log line, a counter and an audit event in the route's
// organization. An operator reads these before switching to enforce.
func (s *Service) recordBarrier(c *gin.Context, ctx context.Context, routeID, mode, reason string, refused bool) {
	requestBarrierTotal.WithLabelValues(mode, reason).Inc()
	event := "proxy_request_barrier_would_block"
	if refused {
		event = "proxy_access_denied"
	}
	source := c.Request.Header.Get("Origin")
	if source == "" {
		source = c.Request.Header.Get("Referer")
	}
	s.logger.Warn("cross-application request",
		zap.String("mode", mode), zap.Bool("refused", refused), zap.String("reason", reason),
		logsafe.String("host", c.Request.Host), logsafe.String("method", c.Request.Method),
		logsafe.String("path", logsafe.Path(c.Request.URL.Path)), logsafe.String("origin", source))

	details := map[string]interface{}{
		"reason": "cross_app_request", "barrier_reason": reason, "mode": mode,
		"host": c.Request.Host, "method": c.Request.Method, "path": c.Request.URL.Path,
		"origin": source, "sec_fetch_site": c.Request.Header.Get("Sec-Fetch-Site"),
	}
	original := c.Request
	c.Request = original.WithContext(ctx)
	s.logAuditEvent(c, event, routeID, "proxy_route", details)
	c.Request = original
	if s.auditService != nil {
		if err := s.auditService.RecordEvent(ctx, appaccess.SourceProxy, event, routeID, "", c.ClientIP(), details); err != nil {
			s.logger.Warn("request barrier record not written", zap.String("route_id", routeID), zap.Error(err))
		}
	}
}

// reservedPathBarrier is the barrier on the proxy's own paths of an
// application's host, /access/.auth/..., which the service's router serves.
func (s *Service) reservedPathBarrier(c *gin.Context) {
	if !carriesGateSession(c.Request) {
		c.Next()
		return
	}
	ctx := c.Request.Context()
	var route *ProxyRoute
	if s.db != nil && s.db.Pool != nil {
		// The route HostHandler placed the request in, where it did. A route
		// that cannot be read names no origin.
		found, err := s.routeForRequest(c)
		switch {
		case err == nil:
			route = found
			if orgCtx, err := s.withRouteOrganization(ctx, route); err == nil {
				ctx = orgCtx
			}
		case !errors.Is(err, pgx.ErrNoRows):
			s.logger.Error("the route for a host could not be read; the request barrier admits no named origin", zap.Error(err))
		}
	}
	if s.requestBarrier(c, ctx, route) {
		c.Next()
	}
}
