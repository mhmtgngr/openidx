package access

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/netutil"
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
// not make the platform's addresses unknown for good, which would refuse every
// target: the name stays refused by itself and by the last addresses it had.
// For declaredGrace after a name is first needed, while no lookup of it has
// answered, targets are refused as unverifiable and the lookup is retried; after
// that they are judged without its addresses.
//
// An install can declare many services that are not running, so a judgement
// does not wait for a name whose last lookup gave no answer.
var declaredOnlyHosts sync.Map

// overlayHosts holds the hosts only the Ziti overlay is reached at. The
// configuration names them on every install (ziti-controller, by default), so
// while the overlay is not in use they follow the rules above: nothing dials
// them, and a resolver that fails for a name it does not know would refuse every
// target for good. While it is in use, or that is not known yet, they are hosts
// the service dials.
var overlayHosts sync.Map

// hostIsDialed reports whether the service itself connects to this platform
// host, so that targets are refused while its addresses are not known.
func hostIsDialed(name string) bool {
	if _, ok := declaredOnlyHosts.Load(name); ok {
		return false
	}
	_, overlay := overlayHosts.Load(name)
	return !overlay || !publishZitiOff.Load()
}

// registerOverlayHosts and registerDeclaredHosts register platform hosts under
// the rule of overlayHosts or declaredOnlyHosts. A host already registered keeps
// the rule it has.
func registerOverlayHosts(hosts ...string)  { registerHostsAs(&overlayHosts, hosts) }
func registerDeclaredHosts(hosts ...string) { registerHostsAs(&declaredOnlyHosts, hosts) }

func registerHostsAs(kind *sync.Map, hosts []string) {
	platformHostsMu.Lock()
	defer platformHostsMu.Unlock()
	before := len(platformHosts)
	addPlatformHosts(hosts)
	for _, h := range platformHosts[before:] {
		kind.Store(h, true)
	}
}

const (
	declaredGrace   = 30 * time.Second
	declaredRetry   = 5 * time.Second
	declaredWorkers = 32
)

var (
	declaredSlots  = make(chan struct{}, declaredWorkers)
	declaredLogger atomic.Pointer[zap.Logger]
)

// unanswered reports whether targets wait for this declared name's first answer.
func (e *platformName) unanswered(now time.Time) bool {
	return e.goodAt.IsZero() && now.Sub(e.since) < declaredGrace
}

// declaredLookups is one judgement's share of the declared names: the lookups it
// starts, and those it waits for.
type declaredLookups struct {
	due   []func(netutil.Resolver)
	waits []chan struct{}
}

// planDeclared decides, with platformAddrCache.mu held, whether name is looked up now
// and whether this judgement waits for it. It waits for a first lookup during
// the grace period, and for the refresh of a name whose last lookup answered.
func (d *declaredLookups) planDeclared(name string, e *platformName, now time.Time) {
	first := e.at.IsZero() && e.unanswered(now)
	answers := !e.at.IsZero() && !e.failed
	every := publishPlatformTTL
	if e.unanswered(now) {
		every = declaredRetry
	}
	switch {
	case e.busy != nil:
		if first || (answers && now.Sub(e.goodAt) > denylistMaxAge) {
			d.waits = append(d.waits, e.busy)
		}
	case e.at.IsZero() || now.Sub(e.at) >= every:
		busy := make(chan struct{})
		e.busy = busy
		if first || answers {
			d.waits = append(d.waits, busy)
		}
		clock := guardNow
		d.due = append(d.due, func(r netutil.Resolver) { lookupDeclared(r, clock, name, e) })
	}
}

// startDeclared runs the lookups. None of them holds the judgement up.
func (d *declaredLookups) startDeclared(r netutil.Resolver) {
	for _, run := range d.due {
		go run(r)
	}
}

// awaitDeclared waits for the lookups this judgement needs, for one lookup's timeout in
// all.
func (d *declaredLookups) awaitDeclared() {
	if len(d.waits) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), platformLookupTimeout)
	defer cancel()
	for _, ch := range d.waits {
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

// lookupDeclared looks one declared name up and records the answer. A lookup
// that gives none is reported once until the name answers again.
func lookupDeclared(r netutil.Resolver, clock func() time.Time, name string, e *platformName) {
	declaredSlots <- struct{}{}
	defer func() { <-declaredSlots }()
	ctx, cancel := context.WithTimeout(context.Background(), platformLookupTimeout)
	defer cancel()
	ips, err := r.LookupNetIP(ctx, "ip", name)

	c := &platformAddrCache
	c.mu.Lock()
	defer c.mu.Unlock()
	defer func() { close(e.busy); e.busy = nil }()
	e.at = clock()
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		e.addrs = make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			e.addrs = append(e.addrs, ip.Unmap().WithZone(""))
		}
	case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
		e.addrs = nil
	default:
		if logger := declaredLogger.Load(); logger != nil && !e.failed {
			logger.Warn("a host named in PUBLISH_PLATFORM_HOSTS could not be looked up; "+
				"until it can, it is refused by its name and any address it had before",
				zap.String("host", name), zap.Error(err))
		}
		e.failed = true
		return
	}
	e.failed, e.goodAt = false, e.at
}

// WarmPublishPlatform looks the platform's names up until every declared name
// has answered or its grace period is over. Without it the grace period starts
// with the first administrator who publishes something, and refuses them.
func WarmPublishPlatform(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, declaredGrace+declaredRetry)
	defer cancel()
	t := time.NewTicker(declaredRetry)
	defer t.Stop()
	for {
		platformHostsMu.Lock()
		names := slices.Clone(platformHosts)
		platformHostsMu.Unlock()
		if _, problem := platformAddrs(names); problem == "" {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// declarePlatformHosts registers the comma-separated PUBLISH_PLATFORM_HOSTS.
func declarePlatformHosts(list string, logger *zap.Logger) {
	declaredLogger.Store(logger)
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
		registerDeclaredHosts(entry)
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
