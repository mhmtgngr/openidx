package access

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/netutil"
)

// TestMain points the publish guard at loopback for the whole package. The
// package's upstreams are httptest servers on 127.0.0.1, which the publish
// guard would otherwise refuse. The tests of the guard itself pin the real
// judgement (pinPublishGuard) where they need it.
func TestMain(m *testing.M) {
	// Private ranges pass too: the package's tests name made-up private hosts
	// (10.0.0.x) in routes that are written to fake controllers.
	allow, err := netutil.ParseAllowlist("127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")
	if err != nil {
		panic(err)
	}
	// Made-up host names resolve to a made-up private address: saving a target
	// judges what its name resolves to, and no test depends on real DNS.
	made := netutil.ResolverFunc(func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if strings.HasSuffix(host, ".example.net") {
			return []netip.Addr{netip.MustParseAddr("10.0.0.251")}, nil
		}
		for _, suffix := range []string{".internal", ".internal.example", ".example.test"} {
			if strings.HasSuffix(host, suffix) {
				return []netip.Addr{netip.MustParseAddr("10.0.0.250")}, nil
			}
		}
		return net.DefaultResolver.LookupNetIP(ctx, network, host)
	})
	// The platform's own names (this host's, a made-up router's) resolve to
	// nothing unless a test says otherwise.
	publishPlatformResolver = netutil.ResolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	})
	g := netutil.NewOutboundGuard(allow).WithProxy(nil).WithResolver(made)
	publishOutbound = func() *netutil.OutboundGuard { return g }
	os.Exit(m.Run())
}
