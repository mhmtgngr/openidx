package access

// APPLICATION HOSTS HAVE A CHAIN OF THEIR OWN.
//
// The proxy used to be the access service's NoRoute handler, so an application
// shared its host name with the service: a path of the application's that had
// the name of one of the service's (/api/..., /health, /metrics,
// /access/...) was answered by the service, and everything the application sent
// carried the service's security headers, Access-Control-Allow-Origin: * and
// the blanket 204 to OPTIONS.
//
// HostHandler splits the two by the request's Host, before any of the service's
// middleware runs. On an application host every path outside the reserved
// prefix is forwarded to the application, on a chain that holds only what
// newApplicationChain is given and the route's own controls (handleProxy).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// reservedPrefix is the part of an application host's path space that stays
// the access service's: signing in and out, and the session.
const reservedPrefix = "/access/.auth/"

// decidePath is the forward-auth decide endpoint, on the access service's own
// host.
const decidePath = "/api/v1/access/auth/decide"

// sessionRequiredHeader marks the 401 a request without a session gets when it
// is not a navigation, so a script can tell it from a 401 of the
// application's own and reload the page to sign in.
const sessionRequiredHeader = "X-OpenIDX-Session-Required"

// The values of proxy_routes.cors_preflight_mode (migration 274): who answers
// a CORS preflight that carries no session.
const (
	preflightRefuse  = "refuse"
	preflightByProxy = "proxy"
	preflightForward = "forward"
)

type applicationRouteKey struct{}

// HostHandler serves application hosts with their own handler chain and every
// other request with service, the access service's router.
//
// The application chain resolves the client's address by the trusted-proxy
// configuration, which newApplicationChain applies and reports on log;
// chain is what runs in front of the proxy on an application host. Neither
// chain's response headers, rate limit or OPTIONS answer reaches the other.
// cmd/access-service builds it through ApplicationHandler.
func (s *Service) HostHandler(service http.Handler, log *zap.Logger, chain ...gin.HandlerFunc) http.Handler {
	app := abortAfter(s.newApplicationChain(log, chain...))
	service = abortAfter(limitOwnRequestHeaders(service))
	signOut := s.newSignOutChain(log, chain...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, err := s.applicationRoute(r.Context(), r.Host)
		if err == nil && route != nil && strings.HasPrefix(r.URL.Path, reservedPrefix) {
			// Signing in and out on an application host is the service
			// router's, in the organization of the host's route.
			var ctx context.Context
			if ctx, err = s.withRouteOrganization(r.Context(), route); err == nil {
				service.ServeHTTP(w, r.WithContext(context.WithValue(ctx, applicationRouteKey{}, route)))
				return
			}
		}
		switch {
		case err != nil && isSignOut(r):
			signOut.ServeHTTP(w, r)
		case err != nil:
			// Whose host this is cannot be read. The service's handlers must not
			// answer on what may be an application's host.
			s.logger.Error("the route for a host could not be read; the request is refused",
				logsafe.String("host", r.Host), zap.Error(err))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"access could not be verified"}`))
		case route == nil && s.isUnpublishedAppHost(r.Host):
			answerUnpublishedHost(w)
		case route == nil:
			service.ServeHTTP(w, r)
		default:
			app.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), applicationRouteKey{}, route)))
		}
	})
}

// HostOrganization is the service router's tenant resolver, skipped for a
// request HostHandler has already placed in its host's route organization: the
// resolver would take the client's X-Org-Slug or the default organization, and
// with the fallback off refuse. Forward-auth is skipped for the same reason:
// the edge names no organization, and forwardAuthOrganization takes it from the
// route of the host the edge asks about.
func HostOrganization(resolver gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		_, placed := c.Request.Context().Value(applicationRouteKey{}).(*ProxyRoute)
		if placed || c.Request.URL.Path == decidePath {
			c.Next()
			return
		}
		resolver(c)
	}
}

// forwardAuthRouteKey carries the route forwardAuthRoute found.
type forwardAuthRouteKey struct{}

// forwardAuthOrganization puts a forward-auth question in the organization of
// the route it asks about, before a bearer is held to that organization. A host
// with no route is in none, and handleAuthDecide refuses it.
func (s *Service) forwardAuthOrganization(c *gin.Context) {
	if _, handled := s.forwardAuthRoute(c); handled {
		c.Abort()
		return
	}
	c.Next()
}

// forwardAuthRoute is the route the edge asks about, or nil when the host has
// none. The request is in the route's organization from there on, as
// handleProxy's is. handled is true when it has answered: what cannot be read
// is refused.
func (s *Service) forwardAuthRoute(c *gin.Context) (route *ProxyRoute, handled bool) {
	if route, ok := c.Request.Context().Value(forwardAuthRouteKey{}).(*ProxyRoute); ok {
		return route, false
	}
	route, err := s.findRouteByHost(c.Request.Context(), forwardAuthHost(c))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false
	}
	var ctx context.Context
	if err == nil {
		ctx, err = s.withRouteOrganization(c.Request.Context(), route)
	}
	if err != nil {
		s.logger.Error("the route for a host could not be read; the request is refused", zap.Error(err))
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access could not be verified"})
		return nil, true
	}
	c.Request = c.Request.WithContext(context.WithValue(ctx, forwardAuthRouteKey{}, route))
	return route, false
}

// forwardAuthHost is the host the edge asks about.
func forwardAuthHost(c *gin.Context) string {
	if host := c.GetHeader("X-Forwarded-Host"); host != "" {
		return host
	}
	// Not c.GetHeader("Host"): the server moves Host out of the header map, so
	// that read is always empty.
	return c.Request.Host
}

// newApplicationChain is the application-host chain: the given middleware and
// then the proxy, which holds the route's own controls. It is the one place
// the chain is put together.
func (s *Service) newApplicationChain(log *zap.Logger, chain ...gin.HandlerFunc) *gin.Engine {
	app := gin.New()
	middleware.ConfigureTrustedProxies(app, log)
	app.Use(appStreamLimits)
	app.Use(applicationHSTS)
	app.Use(chain...)
	// Inside the given middleware, so that its recovery sees the request
	// without its headers.
	app.Use(middleware.ScrubRequestOnPanic)
	app.Use(refuseForwardAuthQuestion)
	app.NoRoute(s.handleProxy)
	return app
}

// refuseForwardAuthQuestion refuses an edge's forward-auth question asked on
// an application host. The decide path is the application's there, so an edge
// that keeps the application's Host on its auth subrequest would be answered by
// the application, and would read its 200 as an admission. The headers name the
// request being asked about; an ordinary request to the application has none.
func refuseForwardAuthQuestion(c *gin.Context) {
	if c.Request.URL.Path == decidePath {
		for _, h := range []string{"X-Forwarded-Uri", "X-Forwarded-Method", "X-Original-Uri", "X-Original-Url"} {
			if c.GetHeader(h) != "" {
				c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
					"error": "forward-auth must be asked at the access service's own host, not an application's",
				})
				return
			}
		}
	}
	c.Next()
}

// applicationRoute is the enabled route whose application host is host, or nil
// when host is not an application's: no route serves it, it is one of
// OpenIDX's own, or it is a name services call each other by (internalName).
// The last is answered without a lookup, so probes and service calls do not
// depend on the database here.
func (s *Service) applicationRoute(ctx context.Context, host string) (*ProxyRoute, error) {
	if s.db == nil || s.db.Pool == nil || isOpenIDXHost(s.config, host) || internalName(host) {
		return nil, nil
	}
	route, err := s.findRouteByHost(ctx, host)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return route, err
}

// withRouteOrganization puts the route's organization on ctx. The request's
// host names the route and the route names the tenant, on every path: the
// tenant resolver attaches none on the probe and branding paths, which are the
// application's own on its host, and takes a client's X-Org-Slug. Under row
// security a request in no organization, or in another one, reads none of the
// tenant's policies and groups.
func (s *Service) withRouteOrganization(ctx context.Context, route *ProxyRoute) (context.Context, error) {
	if org, err := orgctx.From(ctx); err == nil && org.ID == route.OrgID && org.Slug != "" {
		return ctx, nil
	}
	org := orgctx.Org{ID: route.OrgID}
	if err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx),
		`SELECT slug FROM organizations WHERE id = $1::uuid`, route.OrgID).Scan(&org.Slug); err != nil {
		return nil, fmt.Errorf("read the organization of route %s: %w", route.ID, err)
	}
	return orgctx.With(ctx, org), nil
}

// routeForRequest is the route for the request's host: the one HostHandler
// already read, or a lookup.
func (s *Service) routeForRequest(c *gin.Context) (*ProxyRoute, error) {
	if route, ok := c.Request.Context().Value(applicationRouteKey{}).(*ProxyRoute); ok {
		return route, nil
	}
	return s.findRouteByHost(c.Request.Context(), c.Request.Host)
}

// reconcileApplicationHosts converges the APISIX edge after a route changed,
// where APISIX owns the edge, so a new application's host is routed to the
// access service without waiting for a restart.
func (s *Service) reconcileApplicationHosts(ctx context.Context) {
	if s.browzerTargetManager == nil || s.browzerTargetManager.apisixReconciler == nil {
		return
	}
	if err := s.browzerTargetManager.apisixReconciler.Reconcile(ctx); err != nil {
		s.logger.Warn("APISIX reconcile after a route change failed", zap.Error(err))
	}
}

// routeHostName is a Host header's name as route hosts are compared: no port,
// no brackets, lower case, no trailing dot.
func routeHostName(host string) string {
	return strings.TrimSuffix(sessionHost(host), ".")
}

// openidxHosts are the host names OpenIDX itself answers on, from the
// configuration: the access service's own, the console's, the issuer's and the
// one the edge asks for forward-auth.
func openidxHosts(cfg *config.Config) map[string]bool {
	hosts := map[string]bool{}
	if cfg == nil {
		return hosts
	}
	if h := routeHostName(cfg.AccessProxyDomain); h != "" {
		hosts[h] = true
	}
	for _, raw := range []string{cfg.PublicBaseURL, cfg.OAuthIssuer, cfg.APISIXForwardAuthURI} {
		if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
			hosts[routeHostName(u.Host)] = true
		}
	}
	return hosts
}

// isOpenIDXHost reports whether host is one of OpenIDX's own. A route on such a
// host does not make it an application host: an organization's route could
// otherwise receive the console's and the API's requests, tokens included.
func isOpenIDXHost(cfg *config.Config, host string) bool {
	return openidxHosts(cfg)[routeHostName(host)]
}

// internalName reports whether host is a name the platform's services and
// probes call each other by, and so not a published application's: an address,
// a single-label name (a compose or Kubernetes service name, localhost), a name
// under a cluster's or the loopback's suffix, or the access service's own name
// with its namespace. A route on such a name is still proxied by the service's
// router for paths the service does not serve itself.
func internalName(host string) bool {
	h := routeHostName(host)
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	first, rest, dotted := strings.Cut(h, ".")
	if !dotted {
		return true
	}
	for _, suffix := range []string{".svc", ".cluster.local", ".localhost", ".localdomain"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	// "<release>-access-service.<namespace>", as a chart names it.
	return !strings.Contains(rest, ".") && (first == "access-service" || strings.HasSuffix(first, "-access-service"))
}

// isNavigation reports whether a person's browser is loading a page, so a
// redirect to sign in can be followed. A browser that sends Fetch Metadata says
// so itself (Sec-Fetch-Mode: navigate, or Sec-Fetch-Dest: document); without
// it, only a GET that asks for HTML is one.
func isNavigation(r *http.Request) bool {
	mode, dest := r.Header.Get("Sec-Fetch-Mode"), r.Header.Get("Sec-Fetch-Dest")
	if mode != "" || dest != "" {
		return mode == "navigate" || dest == "document"
	}
	return r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

// isPreflight reports whether r is a CORS preflight: an OPTIONS that names both
// its origin and the method it asks for.
func isPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && r.Header.Get("Origin") != "" &&
		r.Header.Get("Access-Control-Request-Method") != ""
}

// askToSignIn answers a request that has no session on a route that needs one:
// a navigation is redirected to sign in, anything else is told 401. Nothing is
// forwarded either way.
func (s *Service) askToSignIn(c *gin.Context, route *ProxyRoute) {
	if !isNavigation(c.Request) {
		c.Header(sessionRequiredHeader, "true")
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "sign in to this application first", "code": "session_required"})
		return
	}
	// Redirect to login, back to this path on this host afterwards. RequestURI
	// and not URL.String(): a request line in absolute form names a scheme and
	// host of its own, and they are not this one.
	c.Redirect(http.StatusFound, signInAddress(route, c.Request.URL.RequestURI()))
}

// preflightOriginListed reports whether the preflight's one Origin is on the
// route's list, exactly. There is no wildcard, and "null" is never listed.
func preflightOriginListed(route *ProxyRoute, r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) != 1 || values[0] == "null" || values[0] == "*" {
		return false
	}
	for _, listed := range route.CORSAllowedOrigins {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(listed), "/"), values[0]) {
			return true
		}
	}
	return false
}

// preflightWithoutSession decides a preflight that carries no session, as the
// route says. It returns true when the preflight is to be forwarded to the
// application, having removed from it everything a preflight does not carry;
// otherwise it has answered.
func (s *Service) preflightWithoutSession(c *gin.Context, route *ProxyRoute) (forward bool) {
	mode := route.CORSPreflightMode
	if (mode != preflightByProxy && mode != preflightForward) || !preflightOriginListed(route, c.Request) {
		c.JSON(http.StatusForbidden, gin.H{
			"error": "cross-origin preflight is not allowed for this application",
			"code":  "cors_preflight_refused",
		})
		return false
	}
	if mode == preflightByProxy {
		h := c.Writer.Header()
		h.Set("Access-Control-Allow-Origin", c.Request.Header.Get("Origin"))
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Access-Control-Allow-Methods", c.Request.Header.Get("Access-Control-Request-Method"))
		if asked := c.Request.Header.Get("Access-Control-Request-Headers"); asked != "" {
			h.Set("Access-Control-Allow-Headers", asked)
		}
		h.Set("Access-Control-Max-Age", "600")
		h.Set("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers")
		c.Status(http.StatusNoContent)
		return false
	}
	bare := c.Request.Clone(c.Request.Context())
	bare.Header = http.Header{}
	for _, name := range preflightHeaders {
		if v := c.Request.Header.Values(name); len(v) > 0 {
			bare.Header[http.CanonicalHeaderKey(name)] = v
		}
	}
	bare.Body, bare.ContentLength, bare.TransferEncoding, bare.Trailer = http.NoBody, 0, nil, nil
	c.Request = bare
	return true
}

// preflightHeaders are the request headers a preflight forwarded without a
// session keeps. A preflight a browser sends carries no cookie, no
// Authorization and no header of the page's own, so anything else is not one.
var preflightHeaders = []string{
	"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers",
	"Access-Control-Request-Private-Network", "Accept", "Accept-Encoding", "Accept-Language",
	"Referer", "User-Agent", "Sec-Fetch-Mode", "Sec-Fetch-Site", "Sec-Fetch-Dest",
}

// validatePreflight refuses a preflight setting that could not mean what it
// says: an unknown mode, or a mode that uses the origin list with a list that
// names no origin or something that is not one.
func validatePreflight(mode string, origins []string) error {
	switch mode {
	case preflightRefuse:
		return nil
	case preflightByProxy, preflightForward:
	default:
		return errors.New("invalid cors_preflight_mode (expected refuse, proxy, or forward)")
	}
	if len(origins) == 0 {
		return errors.New("cors_preflight_mode " + mode + " needs cors_allowed_origins")
	}
	for _, o := range origins {
		u, err := url.Parse(strings.TrimSuffix(o, "/"))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			strings.Contains(u.Host, "*") || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("cors_allowed_origins must list origins such as https://app.example.com")
		}
		if _, port, err := net.SplitHostPort(u.Host); err == nil && port == "" {
			return errors.New("cors_allowed_origins has an empty port")
		}
	}
	return nil
}
