package netutil

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
)

// PrivateNetworkGuard is the guard for addresses an organization configures
// that are expected to be inside the operator's network: an application's
// logout endpoint, an SMS gateway, an EDR console, an MCP server. Private
// addresses pass. Every other kind of internal address is refused, loopback and
// link-local (the cloud metadata endpoint) above all, and so are the platform's
// own stores (RegisterPlatformEndpoints). OIDX_OUTBOUND_ALLOWLIST admits
// further addresses, but never a store.
var PrivateNetworkGuard = sync.OnceValue(func() *OutboundGuard {
	g, _ := DefaultOutboundGuard()
	return newPrivateNetworkGuard(g, &platformEndpoints)
})

func newPrivateNetworkGuard(g *OutboundGuard, stores *endpointSet) *OutboundGuard {
	dial := g.dial
	return g.WithClassifier(func(a netip.Addr) string {
		if a.Unmap().IsPrivate() {
			return ""
		}
		return internalReason(a)
	}).WithDialer(func(ctx context.Context, network, address string) (net.Conn, error) {
		// address is the one the guard has judged, already an IP and a port. A
		// store is refused by both: on a single-host install applications share
		// its address.
		if stores.has(ctx, g.resolver, address) {
			return nil, &DestinationError{Host: address, Reason: "is one of the platform's own services"}
		}
		return dial(ctx, network, address)
	})
}

var platformEndpoints endpointSet

// RegisterPlatformEndpoints names the platform's own stores, as the URLs the
// configuration has for them; a value may list several, separated by commas.
// Each service calls it at startup.
func RegisterPlatformEndpoints(urls ...string) { platformEndpoints.add(urls...) }

// endpointSet is a set of host and port pairs, compared by address.
type endpointSet struct {
	mu    sync.Mutex
	hosts map[string][]string // host -> ports
}

func (e *endpointSet) add(urls ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.hosts == nil {
		e.hosts = map[string][]string{}
	}
	for _, list := range urls {
		for _, raw := range strings.Split(list, ",") {
			if host, port := endpointOf(raw); host != "" && port != "" {
				e.hosts[host] = append(e.hosts[host], port)
			}
		}
	}
}

// has reports whether address, an IP and a port, is one of the endpoints. Only the
// names on a matching port are looked up.
func (e *endpointSet) has(ctx context.Context, r Resolver, address string) bool {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	_, port, _ := net.SplitHostPort(address)

	e.mu.Lock()
	var names []string
	for host, ports := range e.hosts {
		for _, p := range ports {
			if p == port {
				names = append(names, host)
				break
			}
		}
	}
	e.mu.Unlock()

	for _, name := range names {
		if lit, err := netip.ParseAddr(name); err == nil {
			if lit.Unmap() == ip {
				return true
			}
			continue
		}
		found, err := r.LookupNetIP(ctx, "ip", name)
		if err != nil {
			continue
		}
		for _, a := range found {
			if a.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

var defaultPorts = map[string]string{
	"postgres": "5432", "postgresql": "5432", "redis": "6379", "rediss": "6379",
	"nats": "4222", "http": "80", "https": "443",
}

func endpointOf(raw string) (host, port string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if !strings.Contains(raw, "://") {
		raw = "tcp://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", ""
	}
	port = u.Port()
	if port == "" {
		port = defaultPorts[u.Scheme]
	}
	return strings.TrimSuffix(u.Hostname(), "."), port
}
