package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/openidx/openidx/internal/common/netutil"
)

// The other tests' EDR and MCP servers are on loopback.
func init() {
	loopback := netutil.NewOutboundGuard(netutil.Allowlist{}).WithClassifier(func(netip.Addr) string { return "" })
	connectorOutbound = func() *netutil.OutboundGuard { return loopback }
}

func TestAnMCPServerCannotBeThisHost(t *testing.T) {
	prev := connectorOutbound
	connectorOutbound = netutil.PrivateNetworkGuard
	t.Cleanup(func() { connectorOutbound = prev })
	reached := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer srv.Close()

	_, _, err := (&Service{}).forwardMCP(context.Background(), &MCPServer{UpstreamURL: srv.URL}, "x", nil)
	if reached || !errors.Is(err, netutil.ErrDestinationNotAllowed) {
		t.Fatalf("reached=%v err=%v; want a refusal before the connection", reached, err)
	}
}
