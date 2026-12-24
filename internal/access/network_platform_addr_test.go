package access

import (
	"strings"
	"testing"
)

// The guard knew the platform's services by name. A network resource could name
// one by its address, inside a CIDR, or under another name.
func TestANewNetworkTargetIsHeldAgainstThePlatformsAddresses(t *testing.T) {
	dns := newFakeDNS(map[string]string{
		"store.corp.example": "10.0.0.5", "alias.corp.example": "10.0.0.5", "crm.corp.example": "10.0.0.70",
	})
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t, "store.corp.example", "10.0.0.66")

	target := func(f func(*NetworkTarget)) NetworkTarget {
		n := NetworkTarget{ApplicationID: "a", Protocols: []string{"tcp"}, PortRanges: []PortRange{{Low: 443, High: 443}}}
		f(&n)
		return n
	}
	for _, tc := range []struct {
		name    string
		target  NetworkTarget
		refused string
	}{
		{"its address", target(func(n *NetworkTarget) { n.Hosts = []string{"10.0.0.5"} }), "address of the platform"},
		{"a CIDR around it", target(func(n *NetworkTarget) { n.CIDRs = []string{"10.0.0.0/26"} }), "address of the platform"},
		{"another name for it", target(func(n *NetworkTarget) { n.Hosts = []string{"alias.corp.example"} }), "address of the platform"},
		{"a forward address", target(func(n *NetworkTarget) {
			n.Hosts, n.ForwardAddress = []string{"crm.corp.example"}, "10.0.0.5"
		}), "address of the platform"},
		{"another name for an address given literally", target(func(n *NetworkTarget) { n.Hosts = []string{"10.0.0.66"} }), "platform itself"},
		{"a neighbour", target(func(n *NetworkTarget) { n.Hosts = []string{"10.0.0.7", "crm.corp.example"} }), ""},
		{"a CIDR beside it", target(func(n *NetworkTarget) { n.CIDRs = []string{"10.0.0.128/25"} }), ""},
		{"a name only the router resolves", target(func(n *NetworkTarget) { n.Hosts = []string{"inside.corp.example"} }), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := normalizeNewNetworkTarget(t.Context(), tc.target)
			if tc.refused == "" && err != nil {
				t.Errorf("refused: %v", err)
			}
			if tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
				t.Errorf("err = %v, want one naming %q", err, tc.refused)
			}
		})
	}

	// A stored target is reported, and a failed lookup neither reports nor
	// revokes: the guard the reconciler asks stays complete.
	stored := target(func(n *NetworkTarget) { n.Hosts = []string{"10.0.0.5"} })
	platform, _ := networkPlatformAddrs()
	if platformTargetWarning(stored, platform) == "" {
		t.Error("a stored target on the platform is not reported")
	}
	dns.fail("store.corp.example")
	resetPublishPlatformCache()
	if _, err := normalizeNewNetworkTarget(t.Context(), target(func(n *NetworkTarget) { n.Hosts = []string{"10.0.0.70"} })); err != errPlatformAddrsUnknown {
		t.Errorf("with a platform name that cannot be looked up: %v", err)
	}
	if g := targetGuard(); g.incomplete != "" {
		t.Errorf("a failed lookup makes the reconciler's guard incomplete: %s", g.incomplete)
	}
}
