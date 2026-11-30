package doctor

import (
	"context"
	"net"
	"strings"
)

// LinkState is what the operating system says about the device's network.
// An empty field means the system did not say. The doctor asks the system,
// never a third-party address: the agent does not probe the person's network
// on anyone's behalf.
type LinkState struct {
	// Network is NetworkUp when an interface is up with a routable address and
	// NetworkDown when none is.
	Network string
	// Internet is the system's own connectivity verdict: InternetFull,
	// InternetNone (connected, but no way out) or InternetPortal (a sign-in
	// page holds the way out).
	Internet string
}

const (
	NetworkUp   = "up"
	NetworkDown = "down"

	InternetFull   = "full"
	InternetNone   = "none"
	InternetPortal = "portal"
)

// checkLink reads the system's view of the network. A device with no network
// fails here and the server checks are not run; a sign-in page fails here
// whatever the server checks find; "no internet" is decided after them
// (linkAfterServer), because an internal server can answer without one.
func checkLink(ctx context.Context, p Probes) (Check, LinkState) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	st := p.Link(ctx)
	c := Check{ID: CheckLink, Status: StatusPass}
	switch {
	case st.Network == NetworkDown:
		c.Status, c.Code = StatusFail, CodeNoNetwork
	case st.Internet == InternetPortal:
		c.Status, c.Code = StatusFail, CodeCaptivePortal
	case st.Network == "" && st.Internet == "":
		c.Status, c.Detail = StatusSkipped, "not known on this system"
	case st.Internet == InternetFull:
		c.Detail = "internet works"
	}
	return c, st
}

// linkAfterServer turns "no internet" into the cause when the server could not
// be reached either; when the server answered, the server is internal and the
// missing internet is not why anything fails.
func linkAfterServer(c Check, st LinkState, serverFailed bool) Check {
	if c.Status == StatusPass && st.Internet == InternetNone && serverFailed {
		c.Status, c.Code = StatusFail, CodeNoInternet
	}
	return c
}

// interfacesUp says whether any interface is up with an address other than a
// loopback or link-local one: the system-independent part of "is there a
// network at all".
func interfacesUp() bool {
	ifs, err := net.Interfaces()
	if err != nil {
		return true // cannot tell: never claim "no network" on a guess
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				return true
			}
		}
	}
	return false
}

// parseNMConnectivity reads `nmcli -t -f CONNECTIVITY general`.
func parseNMConnectivity(out string) string {
	switch strings.TrimSpace(out) {
	case "full":
		return InternetFull
	case "limited", "none":
		return InternetNone
	case "portal":
		return InternetPortal
	}
	return ""
}

// parseWindowsConnectivity reads the IPv4Connectivity of every connection
// profile (Get-NetConnectionProfile), one per line. The best one decides:
// one network with internet is enough.
func parseWindowsConnectivity(out string) LinkState {
	st := LinkState{Network: NetworkDown}
	for _, line := range strings.Split(out, "\n") {
		switch strings.TrimSpace(line) {
		case "":
			continue
		case "Disconnected":
			continue
		case "Internet":
			return LinkState{Network: NetworkUp, Internet: InternetFull}
		case "LocalNetwork", "NoTraffic", "Subnet":
			st = LinkState{Network: NetworkUp, Internet: InternetNone}
		default:
			if st.Internet == "" {
				st = LinkState{Network: NetworkUp}
			}
		}
	}
	return st
}

// linkFromInterfaces is the network state when the system offers nothing
// better: up or down, with no internet verdict.
func linkFromInterfaces() LinkState {
	if interfacesUp() {
		return LinkState{Network: NetworkUp}
	}
	return LinkState{Network: NetworkDown}
}
