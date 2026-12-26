package netutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestPrivateNetworkGuard(t *testing.T) {
	names := map[string]string{"redis": "10.0.0.5", "app.corp.example": "10.0.0.5", "meta.example": "169.254.169.254", "local.example": "127.0.0.1"}
	base := NewOutboundGuard(Allowlist{}).
		WithResolver(ResolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
			if ip, ok := names[host]; ok {
				return []netip.Addr{netip.MustParseAddr(ip)}, nil
			}
			return nil, &net.DNSError{Name: host, IsNotFound: true}
		})).
		WithDialer(func(context.Context, string, string) (net.Conn, error) {
			c, _ := net.Pipe()
			return c, nil
		})
	stores := &endpointSet{}
	stores.add("redis://:pw@redis:6379/0", "http://10.0.0.6:8181, https://10.0.0.7", "", "gone:1")
	g := newPrivateNetworkGuard(base, stores)

	for addr, allowed := range map[string]bool{
		"app.corp.example:443":  true, // shares the store's address, not its port
		"10.0.0.8:8080":         true,
		"8.8.8.8:443":           true,
		"redis:6379":            false,
		"10.0.0.5:6379":         false,
		"app.corp.example:6379": false,
		"10.0.0.6:8181":         false,
		"10.0.0.7:443":          false,
		"127.0.0.1:80":          false,
		"local.example:80":      false,
		"meta.example:80":       false,
		"[::1]:80":              false,
		"100.100.100.200:80":    false,
		"0.0.0.0:80":            false,
	} {
		c, err := g.DialContext(context.Background(), "tcp", addr)
		if c != nil {
			c.Close()
		}
		if allowed != (err == nil) {
			t.Errorf("%s: allowed=%v, err=%v", addr, allowed, err)
		}
		if err != nil && !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("%s: %v is not a refusal", addr, err)
		}
	}
}
