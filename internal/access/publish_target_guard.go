package access

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// A PUBLISHED TARGET MUST NOT POINT AT THE PLATFORM.
//
// An organization's administrator types in the address of an application to
// publish. The access service connects to that address itself: when a user
// opens the route, when discovery reads the application's API document, in the
// health check and in the connection test. Those connections start inside the
// platform's network, so an address that names the platform's own database,
// cache, controller, routers or this host is a request from the tenant to the
// platform, answered to the tenant.
//
// The judgement is the network target guard's (network_target_guard.go), made
// for each address a name resolves to. A name is judged by its addresses, not
// by its spelling, and every address it resolves to must pass. A private
// address passes: an ordinary application lives on one. Loopback, link-local
// and reserved addresses are refused everywhere; the platform's own addresses
// (its interfaces, its configured services, its routers, its controller) are
// refused on every port.
//
// The access service's dialers all go through publishOutbound, which checks
// each connection when it is made, so a name that was allowed when it was saved
// and moves to the platform later is not connected.

// Reasons, as netutil composes them: "is <reason>" and "resolves to <reason>".
const (
	publishReasonReserved = "a loopback, link-local or reserved address"
	publishReasonPlatform = "one of the platform's own addresses"
	// publishUnverifiable is the refusal while the platform's own addresses
	// cannot be known: an incomplete list refuses, it does not allow.
	publishUnverifiable = "unverifiable until the platform's addresses are known"
)

// publishPlatformTTL bounds how long the platform's names are resolved again.
const publishPlatformTTL = 30 * time.Second

// publishOutbound is the guard every connection the access service makes to a
// published target goes through. It is built once, because its transport pools
// connections; a variable so the tests can pin it.
var publishOutbound = sync.OnceValue(func() *netutil.OutboundGuard {
	return netutil.NewOutboundGuard(netutil.Allowlist{}).WithClassifier(publishClassify)
})

// publishPlatformResolver looks the platform's own names up. Tests pin it.
var publishPlatformResolver netutil.Resolver = net.DefaultResolver

// publishZitiOff records that the Ziti overlay is not in use. Its zero value
// means "in use": until the connection settings have been read, the router
// hosts are required, so an unread state refuses more, not less.
var publishZitiOff atomic.Bool

// noteZitiEnabled records whether the overlay is in use. It is called wherever
// the effective connection settings are read.
func noteZitiEnabled(enabled bool) { publishZitiOff.Store(!enabled) }

// publishRoutersRequired reports whether the router hosts must be read before
// the publish guard can judge an address.
func publishRoutersRequired() bool { return !publishZitiOff.Load() }

// publishZitiSource is the service's Ziti connection, read each time the publish
// guard reads the router hosts. Nil until RegisterRoutes sets it.
var publishZitiSource atomic.Pointer[func() *ZitiManager]

// The router hosts are read by the publish guard too, not only by the reconciler
// and the network-resource write API. publishRouterReadMu serialises the reads;
// publishRouterReadAt is the last attempt, for the retry bound.
var (
	publishRouterReadMu sync.Mutex
	publishRouterReadAt time.Time
)

const (
	publishRouterReadRetry   = 5 * time.Second
	publishRouterReadTimeout = 10 * time.Second
)

// setPublishRouterSource records the function that yields the Ziti connection.
func setPublishRouterSource(zitiFn func() *ZitiManager) { publishZitiSource.Store(&zitiFn) }

// refreshPublishRouterHosts reads the router hosts through the service's Ziti
// connection when the overlay is in use and this process's copy is not fresh.
// It runs before each judgement. A read is attempted at most once per
// publishRouterReadRetry, so a controller that cannot be read costs a judgement
// one bounded attempt, not one per connection. A judgement that finds another
// read under way does not wait for it: it is judged with what is known now, and
// an incomplete list refuses.
func refreshPublishRouterHosts() {
	if !publishRoutersRequired() {
		return
	}
	if ok, _ := routerHostsFresh(); ok {
		return
	}
	p := publishZitiSource.Load()
	if p == nil || *p == nil {
		return
	}
	if !publishRouterReadMu.TryLock() {
		return
	}
	defer publishRouterReadMu.Unlock()
	if ok, _ := routerHostsFresh(); ok {
		return
	}
	now := guardNow()
	if !publishRouterReadAt.IsZero() && now.Sub(publishRouterReadAt) < publishRouterReadRetry {
		return
	}
	publishRouterReadAt = now
	ctx, cancel := context.WithTimeout(context.Background(), publishRouterReadTimeout)
	defer cancel()
	// refreshRouterHosts counts a failed read; the judgement then refuses while
	// the list is not fresh.
	_ = refreshRouterHosts(ctx, (*p)())
}

// noteZitiForPublish reads the effective Ziti setting at start-up: the stored
// settings win over the configuration, and a setting that cannot be read counts
// as enabled.
func (s *Service) noteZitiForPublish() {
	if s.config == nil {
		return
	}
	if s.db == nil || s.db.Pool == nil {
		noteZitiEnabled(s.config.ZitiEnabled)
		return
	}
	st, ok, err := loadZitiConnSettings(orgctx.WithBypassRLS(context.Background()), s.db)
	switch {
	case err != nil:
		noteZitiEnabled(true)
	case ok:
		noteZitiEnabled(st.Enabled)
	default:
		noteZitiEnabled(s.config.ZitiEnabled)
	}
}

// setPublishPlatform registers the platform's own endpoints from the
// configuration: every host the platform's services dial, the database and
// cache and the other services it reaches, and the controller. The controller's
// effective address is registered again where its connection is built.
func setPublishPlatform(cfg *config.Config) {
	if cfg == nil {
		return
	}
	SetNetworkTargetPlatformHosts(
		cfg.DatabaseURL, cfg.DatabaseBypassURL, cfg.RedisURL, cfg.RedisRateLimitURL,
		cfg.RedisRevocationURL, cfg.OAuthJWKSURL, cfg.GovernanceURL, cfg.AuditURL,
		cfg.OPAURL, cfg.ElasticsearchURL, cfg.NATSURL, cfg.APISIXAdminURL, cfg.BaoAddr,
		cfg.GuacamoleURL, cfg.GuacamoleZitiURL, cfg.BrowZerBootstrapperAddr,
		cfg.BrowZerRouterHost, cfg.ZitiBrowZerHopAddr, cfg.AuditEdgeAddr,
		os.Getenv("KUBERNETES_SERVICE_HOST"), cfg.ZitiCtrlURL)
	SetNetworkTargetPlatformHosts(strings.Split(cfg.ZitiCtrlURLs, ",")...)
}

// publishTargetRefusal judges a published application's target and its
// specification URL before discovery connects to them. It returns the sentence
// the operator reads, or "" when both may be reached.
func publishTargetRefusal(ctx context.Context, targetURL, specURL string) string {
	g := publishOutbound()
	if err := g.CheckURL(ctx, targetURL); err != nil {
		return "target refused: " + err.Error()
	}
	if specURL != "" {
		if err := g.CheckURL(ctx, specURL); err != nil {
			return "spec refused: " + err.Error()
		}
	}
	return ""
}

// publishReserved reports whether addr is a loopback, link-local, multicast,
// unspecified or reserved address. Those are refused whatever the configuration
// says; a private address is not among them.
func publishReserved(addr netip.Addr) bool {
	if v4, ok := embeddedV4(addr); ok && publishReserved(v4) {
		return true
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() || addr.IsMulticast() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	for _, c := range alwaysDenied {
		if p, err := netip.ParsePrefix(c); err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

// publishClassify judges one address a published target resolves to. It
// returns the kind of address it refuses, or "" to allow it. The judgement is
// rebuilt on each call so that a change of the interfaces, the routers or the
// Ziti setting is seen at once.
func publishClassify(addr netip.Addr) string {
	addr = addr.Unmap()
	refreshPublishRouterHosts()
	g := buildTargetGuard(publishRoutersRequired())
	if g.incomplete != "" {
		return publishUnverifiable
	}
	if publishReserved(addr) {
		return publishReasonReserved
	}
	if g.checkAddr("target", addr) != nil {
		return publishReasonPlatform
	}
	names := make([]string, 0, len(g.platformNames))
	for n := range g.platformNames {
		names = append(names, n)
	}
	slices.Sort(names)
	addrs, problem := platformAddrs(names)
	if problem != "" {
		return publishUnverifiable
	}
	if slices.Contains(addrs, addr) {
		return publishReasonPlatform
	}
	return ""
}

// platformAddrCache is the last answer of platformAddrs.
var platformAddrCache struct {
	mu      sync.Mutex
	key     string       // the names looked up
	at      time.Time    // when the answer below was made
	addrs   []netip.Addr // the answer
	problem string       // why the answer is incomplete; "" when complete
	good    []netip.Addr // the last complete answer
	goodAt  time.Time    // when good was made
}

// resetPublishPlatformCache forgets every answer; tests call it after they
// change the resolver.
func resetPublishPlatformCache() {
	c := &platformAddrCache
	c.mu.Lock()
	defer c.mu.Unlock()
	c.key, c.at, c.addrs, c.problem, c.good, c.goodAt = "", time.Time{}, nil, "", nil, time.Time{}
}

// platformAddrs returns the addresses the platform's own names resolve to, and
// why that list is incomplete ("" when it is complete). A name that does not
// exist protects nothing and is skipped. A lookup that fails for any other
// reason keeps the last complete answer while that is fresh, and otherwise makes
// the list incomplete: the guard then refuses.
func platformAddrs(names []string) ([]netip.Addr, string) {
	c := &platformAddrCache
	key := strings.Join(names, ",")
	c.mu.Lock()
	defer c.mu.Unlock()
	now := guardNow()
	if c.key == key && !c.at.IsZero() && now.Sub(c.at) < publishPlatformTTL {
		return c.addrs, c.problem
	}
	var addrs []netip.Addr
	problem := ""
	for _, name := range names {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, err := publishPlatformResolver.LookupNetIP(ctx, "ip", name)
		cancel()
		var dnsErr *net.DNSError
		switch {
		case err == nil:
			for _, ip := range ips {
				addrs = append(addrs, ip.Unmap())
			}
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			// Not a name the platform resolves: nothing to protect.
		default:
			problem = "a platform name could not be looked up"
		}
	}
	if problem == "" {
		c.good, c.goodAt = addrs, now
	} else if !c.goodAt.IsZero() && now.Sub(c.goodAt) <= denylistMaxAge {
		addrs, problem = c.good, ""
	}
	c.key, c.at, c.addrs, c.problem = key, now, addrs, problem
	return addrs, problem
}
