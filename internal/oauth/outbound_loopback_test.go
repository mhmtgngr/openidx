package oauth

import (
	"net/netip"

	"github.com/openidx/openidx/internal/common/netutil"
)

// Relying parties in these tests are httptest servers. What the real guard
// refuses is tested in internal/common/netutil and, wired in, in
// TestALogoutIsNotDeliveredToThisHost.
func init() {
	prod := relyingPartyGuard
	realRelyingPartyGuard = prod
	loopback := netutil.NewOutboundGuard(netutil.Allowlist{}).WithClassifier(func(netip.Addr) string { return "" })
	relyingPartyGuard = func() *netutil.OutboundGuard { return loopback }
}

var realRelyingPartyGuard func() *netutil.OutboundGuard
