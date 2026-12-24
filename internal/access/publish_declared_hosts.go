package access

import (
	"net/netip"
	"slices"
	"strings"
	"sync"

	"go.uber.org/zap"
)

// THE PLATFORM IS MORE THAN WHAT THE ACCESS SERVICE DIALS.
//
// setPublishPlatform knows the endpoints the access service is configured to
// reach. The other services of an install sit on the same network: the gateway's
// configuration store, the other APIs, the console, the monitoring stack. The
// install declares them in PUBLISH_PLATFORM_HOSTS, and each entry is refused as
// a publish target by its name and by every address it resolves to.

// declaredOnlyHosts holds the hosts that PUBLISH_PLATFORM_HOSTS alone names.
//
// A declared service need not be running, and a lookup of one that is not can
// fail instead of answering "no such host". For these names such a failure does
// not make the platform's addresses unknown, which would refuse every target:
// the name stays refused by itself and by the last addresses it had.
var declaredOnlyHosts sync.Map

func isDeclaredOnlyHost(name string) bool {
	_, ok := declaredOnlyHosts.Load(name)
	return ok
}

// declarePlatformHosts registers the comma-separated PUBLISH_PLATFORM_HOSTS.
func declarePlatformHosts(list string, logger *zap.Logger) {
	for _, entry := range strings.Split(list, ",") {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		if _, err := netip.ParsePrefix(entry); err == nil {
			if logger != nil {
				logger.Warn("PUBLISH_PLATFORM_HOSTS names hosts; put a network in NETWORK_TARGET_DENY_CIDRS",
					zap.String("entry", entry))
			}
			continue
		}
		platformHostsMu.Lock()
		before := len(platformHosts)
		platformHostsMu.Unlock()
		SetNetworkTargetPlatformHosts(entry)
		platformHostsMu.Lock()
		for _, h := range platformHosts[before:] {
			declaredOnlyHosts.Store(h, true)
		}
		platformHostsMu.Unlock()
	}
}

// publishClassifyHost refuses a host that is one of the platform's by its name,
// whether or not the name resolves just now. An address, and "localhost", are
// left to the judgement of the address, which says what kind they are.
func publishClassifyHost(host string) string {
	host = normalizeTargetHost(host)
	if _, err := netip.ParseAddr(host); err == nil || host == "localhost" {
		return ""
	}
	platformHostsMu.Lock()
	defer platformHostsMu.Unlock()
	if slices.Contains(platformHosts, host) {
		return publishReasonPlatform
	}
	return ""
}
