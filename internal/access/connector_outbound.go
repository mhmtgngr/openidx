package access

import "github.com/openidx/openidx/internal/common/netutil"

// connectorOutbound is the guard for the EDR consoles and MCP servers an
// organization registers: they may be private, never this host or the
// platform's stores. A variable so tests can use a server on loopback.
var connectorOutbound = netutil.PrivateNetworkGuard
