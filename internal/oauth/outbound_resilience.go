// Package oauth — outbound resilience helpers.
//
// The OAuth service makes outbound HTTP calls to third parties from a handful
// of well-defined places: SAML metadata fetches, social-login token
// exchanges, social-login userinfo fetches, the GitHub primary-email
// follow-up. Every call site used to construct a one-shot `&http.Client{}`
// with a per-call timeout — fine for the happy path, but when a third party
// goes degraded those call sites still queued up the full timeout per
// request and let a slow upstream burn requests on our side until the
// timeout fired.
//
// Wraps each target behind a named circuit breaker so a failing upstream
// trips and fails fast for a short cool-down window. The CB state is also
// exported via the existing Prometheus metrics in
// `internal/common/resilience` so on-call can see "google oauth is open"
// at a glance.
package oauth

import (
	"net/http"
	"sync"
	"time"

	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/common/resilience"
	"go.uber.org/zap"
)

// orgOutboundGuard is the outbound guard for URLs an organization's
// administrator supplies -- a SAML service provider's metadata URL, an SSF
// stream's delivery endpoint: public addresses, and what
// OIDX_OUTBOUND_ALLOWLIST names, checked at every connection. A variable so
// tests can stand a server up where the guard lets it be reached.
var orgOutboundGuard = func() *netutil.OutboundGuard {
	g, _ := netutil.DefaultOutboundGuard()
	return g
}

// relyingPartyGuard is the guard for the addresses an application registers to
// be told about a logout. Applications live on private addresses, so those
// pass; this host, link-local addresses (the cloud metadata endpoint) and the
// platform's own stores do not. OIDX_OUTBOUND_ALLOWLIST is honoured here too. A
// variable for the same reason as orgOutboundGuard.
var relyingPartyGuard = func() *netutil.OutboundGuard { return netutil.PrivateNetworkGuard() }

var (
	outboundOnce     sync.Once
	outboundRegistry *resilience.Registry
)

// outboundHTTPClient returns a per-target resilient HTTP client. Targets are
// strings like "saml-metadata", "social-google-token", "social-github-email"
// — anything unique enough that on-call can pick out which third party is
// degraded from the Prometheus circuit-breaker metric.
//
// The CB defaults — 5 failures opens the circuit, 30s cool-down, half-open
// probes with a single request — are deliberately conservative; outbound
// calls in this package are rare enough that 5 in a row failing is a real
// signal, not flakiness.
func (s *Service) outboundHTTPClient(target string, timeout time.Duration) *resilience.ResilientHTTPClient {
	return s.outboundClient(target, &http.Client{Timeout: timeout})
}

// relyingPartyHTTPClient calls an address an application registered, through
// relyingPartyGuard and without following a redirect. An SP answers a
// back-channel SAML LogoutRequest with the redirect-binding LogoutResponse it
// would send a browser: the redirect IS the answer, and following it would only
// send this service's own client back to this service's SLO endpoint.
func (s *Service) relyingPartyHTTPClient(target string, timeout time.Duration) *resilience.ResilientHTTPClient {
	return s.outboundClient(target, relyingPartyGuard().Client(timeout))
}

// outboundGuardedHTTPClientNoRedirect is outboundGuardedHTTPClient for a
// request that carries a secret in its body, which a redirect would pass on.
func (s *Service) outboundGuardedHTTPClientNoRedirect(target string, timeout time.Duration) *resilience.ResilientHTTPClient {
	return s.outboundClient(target, orgOutboundGuard().Client(timeout))
}

// outboundGuardedHTTPClient is outboundHTTPClient for a URL an organization's
// administrator supplied: every connection it opens, a redirect's included,
// is held to orgOutboundGuard, so a metadata URL cannot fetch the platform's
// own services or the cloud metadata endpoint, directly or by redirecting.
func (s *Service) outboundGuardedHTTPClient(target string, timeout time.Duration) *resilience.ResilientHTTPClient {
	c := orgOutboundGuard().Client(timeout)
	c.CheckRedirect = nil // follow redirects: each hop dials through the guard
	return s.outboundClient(target, c)
}

func (s *Service) outboundClient(target string, raw *http.Client) *resilience.ResilientHTTPClient {
	outboundOnce.Do(func() {
		outboundRegistry = resilience.NewRegistry()
	})
	cb := outboundRegistry.Get(target)
	if cb == nil {
		cb = resilience.NewCircuitBreaker(resilience.CircuitBreakerConfig{
			Name:         target,
			Threshold:    5,
			ResetTimeout: 30 * time.Second,
			Logger:       s.logger.With(zap.String("component", "oauth-outbound")),
		})
		outboundRegistry.Register(cb)
	}
	return resilience.NewResilientHTTPClient(raw, cb)
}
