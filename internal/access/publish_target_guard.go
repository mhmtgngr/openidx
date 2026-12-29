package access

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap"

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
	return netutil.NewOutboundGuard(netutil.Allowlist{}).WithClassifier(publishClassify).
		WithHostClassifier(publishClassifyHost)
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
func setPublishPlatform(cfg *config.Config, logger *zap.Logger) {
	if cfg == nil {
		return
	}
	SetNetworkTargetPlatformHosts(
		cfg.RedisURL, cfg.RedisRateLimitURL,
		cfg.RedisRevocationURL, cfg.OAuthJWKSURL, cfg.GovernanceURL, cfg.AuditURL,
		cfg.OPAURL, cfg.ElasticsearchURL, cfg.NATSURL, cfg.APISIXAdminURL, cfg.BaoAddr,
		cfg.GuacamoleURL, cfg.GuacamoleZitiURL, cfg.BrowZerBootstrapperAddr,
		cfg.ZitiBrowZerHopAddr, cfg.AuditEdgeAddr,
		os.Getenv("KUBERNETES_SERVICE_HOST"))
	SetNetworkTargetPlatformHosts(cfg.GetRedisSentinelAddresses()...)
	registerDatabaseHosts("DATABASE_URL", cfg.DatabaseURL, logger)
	registerDatabaseHosts("DATABASE_BYPASS_URL", cfg.DatabaseBypassURL, logger)
	// After the hosts dialed whatever the overlay does, which keep the stricter
	// rule. The router of an install without BrowZer is never dialed.
	registerOverlayHosts(append(strings.Split(cfg.ZitiCtrlURLs, ","), cfg.ZitiCtrlURL)...)
	if cfg.BrowZerEnabled {
		registerOverlayHosts(cfg.BrowZerRouterHost)
	} else {
		registerDeclaredHosts(cfg.BrowZerRouterHost)
	}
	// Last, so that a host the service dials itself keeps the stricter rule.
	declarePlatformHosts(cfg.PublishPlatformHosts, logger)
}

// publishDSNUnread records the settings already reported as not understood.
var publishDSNUnread sync.Map

// registerDatabaseHosts registers every host a database connection string
// names, in either of PostgreSQL's forms (a URL, or keyword=value pairs). It is
// read with the driver's own parser. A string that cannot be read is reported
// once and never printed: it holds a password.
func registerDatabaseHosts(setting, dsn string, logger *zap.Logger) {
	if strings.TrimSpace(dsn) == "" {
		return
	}
	// The URL's host is kept even if the driver cannot load the rest.
	if u, err := url.Parse(dsn); err == nil && u.Host != "" {
		SetNetworkTargetPlatformHosts(dsn)
	}
	parsed, err := pgconn.ParseConfig(dsn)
	if err != nil {
		if logger == nil {
			return
		}
		if _, said := publishDSNUnread.LoadOrStore(setting, true); !said {
			logger.Warn("a database connection string was not understood, so its hosts may not be "+
				"protected from being published; name them in NETWORK_TARGET_DENY_CIDRS",
				zap.String("setting", setting))
		}
		return
	}
	hosts := []string{parsed.Host}
	for _, f := range parsed.Fallbacks {
		hosts = append(hosts, f.Host)
	}
	for _, h := range hosts {
		// A path is a unix socket, not an address.
		if !strings.HasPrefix(h, "/") {
			SetNetworkTargetPlatformHosts(h)
		}
	}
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
	if addr.Zone() != "" {
		return publishReasonReserved
	}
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

// platformAddrCache holds the last answer for each of the platform's names, so
// that one name's failed lookup costs only its own entry. The lock is never held
// while a name is looked up: every dial through the guard passes here.
var platformAddrCache struct {
	mu    sync.Mutex
	names map[string]*platformName
}

type platformName struct {
	at     time.Time     // when the name was last looked up; zero = never
	addrs  []netip.Addr  // the last good answer
	goodAt time.Time     // when addrs was read; zero = never
	busy   chan struct{} // closed when the lookup under way ends; nil = none
	since  time.Time     // when the name was first needed
	failed bool          // the last lookup gave no answer
}

const (
	platformLookupTimeout = 2 * time.Second
	platformLookupWorkers = 8
)

// resetPublishPlatformCache forgets every answer; tests call it after they
// change the resolver.
func resetPublishPlatformCache() {
	c := &platformAddrCache
	c.mu.Lock()
	defer c.mu.Unlock()
	c.names = nil
}

// platformAddrs returns the addresses the platform's own names resolve to, and
// why that list is incomplete ("" when it is complete). A name that does not
// exist protects nothing. A lookup that fails for any other reason keeps the
// name's last good answer while that is fresh, and otherwise makes the list
// incomplete: the guard then refuses.
//
// Names due for a lookup are looked up together. While another judgement is
// looking a name up, the last good answer is used; only a name with none is
// waited for. A name that only PUBLISH_PLATFORM_HOSTS declares has its own
// rules (publish_declared_hosts.go).
func platformAddrs(names []string) ([]netip.Addr, string) {
	c := &platformAddrCache
	var due []*platformName
	var dueNames []string
	var wait []chan struct{}
	var declared declaredLookups

	c.mu.Lock()
	if c.names == nil {
		c.names = map[string]*platformName{}
	}
	now := guardNow()
	for _, name := range names {
		e := c.names[name]
		if e == nil {
			e = &platformName{since: now}
			c.names[name] = e
		}
		if !hostIsDialed(name) {
			declared.planDeclared(name, e, now)
			continue
		}
		usable := !e.goodAt.IsZero() && now.Sub(e.goodAt) <= denylistMaxAge
		switch {
		case e.busy != nil:
			if !usable {
				wait = append(wait, e.busy)
			}
		case e.at.IsZero() || now.Sub(e.at) >= publishPlatformTTL:
			e.busy = make(chan struct{})
			due, dueNames = append(due, e), append(dueNames, name)
		}
	}
	resolver := publishPlatformResolver
	c.mu.Unlock()

	declared.startDeclared(resolver)
	slots := make(chan struct{}, platformLookupWorkers)
	var wg sync.WaitGroup
	for i := range due {
		wg.Add(1)
		slots <- struct{}{}
		go func(e *platformName, name string) {
			defer wg.Done()
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(context.Background(), platformLookupTimeout)
			defer cancel()
			ips, err := resolver.LookupNetIP(ctx, "ip", name)
			var dnsErr *net.DNSError
			c.mu.Lock()
			defer c.mu.Unlock()
			e.at = guardNow()
			switch {
			case err == nil:
				e.addrs = make([]netip.Addr, 0, len(ips))
				for _, ip := range ips {
					e.addrs = append(e.addrs, ip.Unmap().WithZone(""))
				}
				e.goodAt = e.at
			case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
				// Not a name the platform resolves: nothing to protect.
				e.addrs, e.goodAt = nil, e.at
			default:
				if logger := declaredLogger.Load(); logger != nil && !e.failed {
					logger.Warn("a host this service connects to could not be looked up; "+
						"publish targets are refused until it can",
						zap.String("host", name), zap.Error(err))
				}
			}
			e.failed = e.goodAt != e.at
			close(e.busy)
			e.busy = nil
		}(due[i], dueNames[i])
	}
	wg.Wait()
	for _, ch := range wait {
		<-ch
	}
	declared.awaitDeclared()

	c.mu.Lock()
	defer c.mu.Unlock()
	now = guardNow()
	var addrs []netip.Addr
	for _, name := range names {
		e := c.names[name]
		if e != nil && !hostIsDialed(name) {
			if e.unanswered(now) {
				return nil, "a declared platform name has not been looked up yet"
			}
			addrs = append(addrs, e.addrs...)
			continue
		}
		if e == nil || e.goodAt.IsZero() || now.Sub(e.goodAt) > denylistMaxAge {
			return nil, "a platform name could not be looked up"
		}
		addrs = append(addrs, e.addrs...)
	}
	return addrs, ""
}
