package access

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// THE PLATFORM'S ADDRESSES, NOT ONLY ITS NAMES.
//
// The network-target guard (network_target_guard.go) refuses the platform's own
// services by the names it knows them by, and by the addresses it was given
// literally. What those names resolve to was compared for published applications
// alone, so a network resource could still name a platform service by its
// address, inside a CIDR, or under another name.
//
// This is judged where a target is saved, not in the guard the reconciler asks:
// there an incomplete list revokes every network resource's access and a refusal
// removes the service, so a failed lookup, or a platform service given a new
// address, would cut off people who are working. The reconciler reports a stored
// target instead (platformTargetWarning).

// errPlatformAddrsUnknown refuses a target while the platform's own names cannot
// be looked up.
var errPlatformAddrsUnknown = errors.New("the target cannot be checked right now: the platform's own names could not be looked up; try again shortly")

// normalizeNewNetworkTarget is normalizeNetworkTarget for a target a request
// brings: it is also held against the platform's addresses.
func normalizeNewNetworkTarget(ctx context.Context, t NetworkTarget) (NetworkTarget, error) {
	norm, err := normalizeNetworkTarget(t)
	if err != nil {
		return NetworkTarget{}, err
	}
	addrs, problem := networkPlatformAddrs()
	if problem != "" {
		return NetworkTarget{}, errPlatformAddrsUnknown
	}
	if err := refusePlatformAddress(norm, addrs, func(name string) []netip.Addr {
		// A name this service cannot resolve is left to the router that will.
		ctx, cancel := context.WithTimeout(ctx, platformLookupTimeout)
		defer cancel()
		found, _ := publishPlatformResolver.LookupNetIP(ctx, "ip", name)
		return found
	}); err != nil {
		return NetworkTarget{}, err
	}
	return norm, nil
}

// networkPlatformAddrs is every address the platform's names resolve to, with
// the ones it was given literally, and why the list is incomplete. This host's
// own interfaces are the guard's.
func networkPlatformAddrs() ([]netip.Addr, string) {
	g := targetGuard()
	names := make([]string, 0, len(g.platformNames))
	for n := range g.platformNames {
		if n != "localhost" {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	addrs, problem := platformAddrs(names)
	if problem != "" {
		return nil, problem
	}
	return append(slices.Clone(addrs), g.platformAddrs...), ""
}

// refusePlatformAddress refuses a target that covers one of the platform's
// addresses, whether by address, by CIDR or by a name resolve answers for. A
// nil resolve leaves names alone. A wildcard names no address to compare.
func refusePlatformAddress(t NetworkTarget, platform []netip.Addr, resolve func(string) []netip.Addr) error {
	hosts := append(append([]string{}, t.Hosts...), t.DNSNames...)
	if t.ForwardAddress != "" {
		hosts = append(hosts, t.ForwardAddress)
	}
	for _, h := range hosts {
		if a, err := netip.ParseAddr(h); err == nil {
			if slices.Contains(platform, a.Unmap()) {
				return fmt.Errorf("%s is an address of the platform itself", h)
			}
			continue
		}
		if resolve == nil || strings.HasPrefix(h, "*.") {
			continue
		}
		for _, a := range resolve(h) {
			if slices.Contains(platform, a.Unmap().WithZone("")) {
				return fmt.Errorf("%q resolves to an address of the platform itself", h)
			}
		}
	}
	for _, c := range t.CIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		for _, a := range platform {
			if p.Contains(a) {
				return fmt.Errorf("CIDR %s contains %s, an address of the platform itself; split it into the networks the resource covers", c, a)
			}
		}
	}
	return nil
}

// platformTargetWarning says why a stored target would be refused if it were
// saved now, or "". Names are not looked up: it runs for every resource on every
// pass.
func platformTargetWarning(t NetworkTarget, platform []netip.Addr) string {
	if err := refusePlatformAddress(t, platform, nil); err != nil {
		return err.Error()
	}
	return ""
}
