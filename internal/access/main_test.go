package access

import (
	"os"
	"testing"

	"github.com/openidx/openidx/internal/common/netutil"
)

// TestMain points the publish guard at loopback for the whole package. The
// package's upstreams are httptest servers on 127.0.0.1, which the publish
// guard would otherwise refuse. The tests of the guard itself pin the real
// judgement (pinPublishGuard) where they need it.
func TestMain(m *testing.M) {
	allow, err := netutil.ParseAllowlist("127.0.0.0/8,::1")
	if err != nil {
		panic(err)
	}
	g := netutil.NewOutboundGuard(allow).WithProxy(nil)
	publishOutbound = func() *netutil.OutboundGuard { return g }
	os.Exit(m.Run())
}
