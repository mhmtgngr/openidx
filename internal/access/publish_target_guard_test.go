package access

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/netutil"
)

// A PUBLISHED APPLICATION'S ADDRESS IS JUDGED LIKE A NETWORK TARGET, BY THE
// ADDRESS IT RESOLVES TO. The access service dials what an organization types
// in as a target: the proxy, discovery, health and connection tests. These tests
// hold that dial to the platform's own addresses, on every port, and let an
// ordinary private address through.
//
// A fake DNS stands in for the resolver and a fake network carries every dial:
// made-up addresses are routed to local test servers, and every dial is
// recorded, so a refused connection and a connection that was never attempted
// look different.

// fakeDNS answers names from a table a test can change. A name missing from
// the table is not found; a name marked failing fails temporarily.
type fakeDNS struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	failing map[string]bool
}

func newFakeDNS(answers map[string]string) *fakeDNS {
	d := &fakeDNS{answers: map[string][]netip.Addr{}, failing: map[string]bool{}}
	for name, list := range answers {
		d.set(name, strings.Split(list, ",")...)
	}
	return d
}

func (d *fakeDNS) set(name string, addrs ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []netip.Addr
	for _, a := range addrs {
		out = append(out, netip.MustParseAddr(strings.TrimSpace(a)))
	}
	d.answers[name] = out
}

func (d *fakeDNS) fail(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.failing[name] = true
}

func (d *fakeDNS) recover(name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.failing, name)
}

func (d *fakeDNS) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failing[host] {
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	addrs, ok := d.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addrs, nil
}

// fakeNet is the network under the guard's dialer. Routed addresses reach a
// local server; every dial the guard makes is recorded.
type fakeNet struct {
	mu     sync.Mutex
	routes map[string]string // "10.0.0.5:8080" -> the server's listener
	dialed []string
}

func (n *fakeNet) route(addr string, srv *httptest.Server) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.routes == nil {
		n.routes = map[string]string{}
	}
	n.routes[addr] = srv.Listener.Addr().String()
}

func (n *fakeNet) dial(ctx context.Context, network, address string) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, address)
	to, ok := n.routes[address]
	n.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no route to %s in the test network", address)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func (n *fakeNet) dials() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dialed...)
}

// countingServer is a local test server that counts what reaches it.
func countingServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if h != nil {
			h(w, r)
			return
		}
		_, _ = io.WriteString(w, "internal secret")
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// pinPublishGuard installs the real publish guard, judged through the fake DNS
// and the fake network, with Ziti off, for the rest of the test. Tests that
// swap a package variable do not call t.Parallel.
func pinPublishGuard(t *testing.T, dns *fakeDNS, nw *fakeNet) {
	t.Helper()
	pinTargetGuard(t)
	prevOutbound := publishOutbound
	prevResolver := publishPlatformResolver
	prevOff := publishZitiOff.Load()
	g := netutil.NewOutboundGuard(netutil.Allowlist{}).WithProxy(nil).
		WithResolver(dns).WithDialer(nw.dial).WithClassifier(publishClassify).
		WithHostClassifier(publishClassifyHost)
	publishOutbound = func() *netutil.OutboundGuard { return g }
	publishPlatformResolver = dns
	publishZitiOff.Store(true)
	prevSource := publishZitiSource.Swap(nil)
	resetPublishPlatformCache()
	t.Cleanup(func() {
		publishOutbound = prevOutbound
		publishPlatformResolver = prevResolver
		publishZitiOff.Store(prevOff)
		publishZitiSource.Store(prevSource)
		resetPublishPlatformCache()
	})
}

// pinPublishRouterSource gives the publish guard the connection it reads the
// router hosts through, for the rest of the test. A nil result means the
// controller cannot be reached. The read throttle starts clear.
func pinPublishRouterSource(t *testing.T, zitiFn func() *ZitiManager) {
	t.Helper()
	publishRouterReadMu.Lock()
	prevAt := publishRouterReadAt
	publishRouterReadAt = time.Time{}
	publishRouterReadMu.Unlock()
	prev := publishZitiSource.Swap(&zitiFn)
	t.Cleanup(func() {
		publishZitiSource.Store(prev)
		publishRouterReadMu.Lock()
		publishRouterReadAt = prevAt
		publishRouterReadMu.Unlock()
	})
}

// pinPublishZiti says whether the Ziti overlay is in use for the rest of the test.
func pinPublishZiti(t *testing.T, enabled bool) {
	t.Helper()
	prev := publishZitiOff.Load()
	publishZitiOff.Store(!enabled)
	t.Cleanup(func() { publishZitiOff.Store(prev) })
}

// staleRouterHosts makes the router hosts never read.
func staleRouterHosts(t *testing.T) {
	t.Helper()
	routerHostsMu.Lock()
	origHosts, origState := routerHosts, routerHostsState
	routerHosts, routerHostsState = nil, discovered{}
	routerHostsMu.Unlock()
	t.Cleanup(func() {
		routerHostsMu.Lock()
		routerHosts, routerHostsState = origHosts, origState
		routerHostsMu.Unlock()
	})
}

// failInterfaceDiscovery makes the host's interfaces unreadable, with no good
// answer from before.
func failInterfaceDiscovery(t *testing.T) {
	t.Helper()
	orig := hostInterfaces
	lastIfaceMu.Lock()
	origDeny, origState := lastIfaceDeny, lastIfaceState
	lastIfaceDeny, lastIfaceState = nil, discovered{}
	lastIfaceMu.Unlock()
	hostInterfaces = func() ([]ifaceAddr, error) { return nil, errors.New("no interface list in the test") }
	t.Cleanup(func() {
		hostInterfaces = orig
		lastIfaceMu.Lock()
		lastIfaceDeny, lastIfaceState = origDeny, origState
		lastIfaceMu.Unlock()
	})
}

func TestAPublishTargetOnAPrivateNetworkIsAcceptedAndThePlatformIsRefusedInEverySpelling(t *testing.T) {
	dns := newFakeDNS(map[string]string{
		"app.corp.example":   "10.0.0.5",
		"hr-app":             "10.0.0.7",
		"10.0.0.5.nip.io":    "10.0.0.5",
		"db.corp.example":    "10.0.0.20",
		"third.corp.example": "10.0.0.20",
		"ctrl.corp.example":  "10.0.0.21",
		"mixed.corp.example": "10.0.0.5,127.0.0.1",
		"router.pinned.test": "10.0.0.30",
		// A host name with an underscore is still a host the platform runs.
		"db_primary.corp.example": "10.0.0.22",
		"localhost":               "127.0.0.1",
		// Spellings the resolver turns into loopback.
		"127.1":      "127.0.0.1",
		"2130706433": "127.0.0.1",
		"0x7f.1":     "127.0.0.1",
		"0177.0.0.1": "127.0.0.1",
	})
	nw := &fakeNet{}
	pinPublishGuard(t, dns, nw)
	withPlatformHosts(t, "postgres://oidx:not-a-secret@db.corp.example:5432/oidx",
		"postgres://oidx@db_primary.corp.example:5432/oidx", "https://ctrl.corp.example:1280")
	t.Setenv("NETWORK_TARGET_DENY_CIDRS", "10.0.0.128/25")
	// This host's own address on a non-bridge interface.
	orig := hostInterfaces
	hostInterfaces = func() ([]ifaceAddr, error) {
		return []ifaceAddr{
			{name: "lo", prefix: netip.MustParsePrefix("127.0.0.1/8")},
			{name: "eth0", prefix: netip.MustParsePrefix("10.0.0.40/24")},
		}, nil
	}
	t.Cleanup(func() { hostInterfaces = orig })

	ctx := context.Background()
	g := publishOutbound()
	for _, u := range []string{
		"http://10.0.0.5:8080/",
		"https://192.168.1.20/",
		"http://app.corp.example/",
		"http://hr-app:8080/",
		"http://10.0.0.5.nip.io/",
	} {
		if err := g.CheckURL(ctx, u); err != nil {
			t.Errorf("%s is a private target and was refused: %v", u, err)
		}
	}

	refused := map[string]string{
		"http://127.0.0.1/":               "loopback",
		"http://localhost/":               "loopback",
		"http://[::1]/":                   "loopback",
		"http://127.1/":                   "loopback",
		"http://2130706433/":              "loopback",
		"http://0x7f.1/":                  "loopback",
		"http://0177.0.0.1/":              "loopback",
		"http://[::ffff:127.0.0.1]/":      "loopback",
		"http://[64:ff9b::7f00:1]/":       "loopback",
		"http://169.254.169.254/latest/":  "loopback",
		"http://[fd00:ec2::254]/":         "loopback",
		"http://0.0.0.0/":                 "loopback",
		"http://user@127.0.0.1/":          "loopback",
		"https://mixed.corp.example/":     "loopback",
		"http://10.0.0.40:8080/":          "platform's own addresses",
		"http://db.corp.example/":         "platform's own addresses",
		"http://10.0.0.20:9999/":          "platform's own addresses",
		"http://third.corp.example/":      "platform's own addresses",
		"https://ctrl.corp.example/":      "platform's own addresses",
		"http://router.pinned.test/":      "platform's own addresses",
		"http://db_primary.corp.example/": "platform's own addresses",
		"http://10.0.0.22/":               "platform's own addresses",
		"http://10.0.0.200/":              "platform's own addresses",
	}
	for u, want := range refused {
		mustRefuseDestination(t, g.CheckURL(ctx, u), want)
	}
	if n := len(nw.dials()); n != 0 {
		t.Errorf("a check at save dialed %v; a save only resolves", nw.dials())
	}
}

func TestThePublishGuardNeedsNoControllerWithZitiOffAndRefusesEverythingWhenAHalfIsMissing(t *testing.T) {
	ctx := context.Background()
	t.Run("ziti off and router hosts never read: a private target is accepted", func(t *testing.T) {
		pinPublishGuard(t, newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}), &fakeNet{})
		staleRouterHosts(t)
		if err := publishOutbound().CheckURL(ctx, "http://10.0.0.5/"); err != nil {
			t.Fatalf("with Ziti off, a private target was refused: %v", err)
		}
	})
	t.Run("interface discovery failing with no earlier answer refuses every target", func(t *testing.T) {
		pinPublishGuard(t, newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}), &fakeNet{})
		failInterfaceDiscovery(t)
		mustRefuseDestination(t, publishOutbound().CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
	})
	t.Run("ziti on and router hosts stale refuses every target", func(t *testing.T) {
		pinPublishGuard(t, newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}), &fakeNet{})
		pinPublishZiti(t, true)
		staleRouterHosts(t)
		mustRefuseDestination(t, publishOutbound().CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
	})
	t.Run("a platform name whose lookup fails temporarily with no earlier answer refuses every target", func(t *testing.T) {
		dns := newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5", "db.corp.example": "10.0.0.20"})
		dns.fail("db.corp.example")
		pinPublishGuard(t, dns, &fakeNet{})
		withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")
		mustRefuseDestination(t, publishOutbound().CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
	})
	t.Run("a platform name that does not exist protects nothing and the guard is complete", func(t *testing.T) {
		pinPublishGuard(t, newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}), &fakeNet{})
		withPlatformHosts(t, "https://gone.corp.example:1280")
		if err := publishOutbound().CheckURL(ctx, "http://10.0.0.5/"); err != nil {
			t.Fatalf("a platform name that does not resolve made the guard refuse a private target: %v", err)
		}
	})
}

// With Ziti on, the router hosts are part of the platform's addresses, and the
// publish guard reads them itself when a judgement finds them not fresh. An
// install without the reconciler, or one that has just started, is not refused
// every target until something else happens to read them.
func TestThePublishGuardReadsTheRouterHostsItNeedsFromTheController(t *testing.T) {
	ctx := context.Background()
	// A controller that lists one router, whose advertised addresses are the
	// platform's own.
	controller := func(t *testing.T) *ZitiManager {
		t.Helper()
		f := newFakeNetCtrl()
		f.routers = []interface{}{map[string]interface{}{
			"id": "er-1", "hostname": "10.0.0.77", "roleAttributes": []string{"ziti-routers"},
			"supportedProtocols": map[string]string{"tls": "tls://10.0.0.78:3022"},
		}}
		return newNetTestManager(t, f)
	}
	dns := func() *fakeDNS { return newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}) }

	t.Run("ziti on and router hosts never read: the controller is read and a private target is accepted", func(t *testing.T) {
		pinPublishGuard(t, dns(), &fakeNet{})
		pinPublishZiti(t, true)
		staleRouterHosts(t)
		zm := controller(t)
		pinPublishRouterSource(t, func() *ZitiManager { return zm })
		if err := publishOutbound().CheckURL(ctx, "http://10.0.0.5/"); err != nil {
			t.Fatalf("with Ziti on and the controller readable, a private target was refused: %v", err)
		}
	})
	t.Run("ziti on and the controller read: a router's own addresses are refused and a private target is still accepted", func(t *testing.T) {
		pinPublishGuard(t, dns(), &fakeNet{})
		pinPublishZiti(t, true)
		staleRouterHosts(t)
		zm := controller(t)
		pinPublishRouterSource(t, func() *ZitiManager { return zm })
		if err := publishOutbound().CheckURL(ctx, "http://10.0.0.5/"); err != nil {
			t.Fatalf("with Ziti on and the controller readable, a private target was refused: %v", err)
		}
		for _, u := range []string{"http://10.0.0.77/", "https://10.0.0.78:3022/"} {
			mustRefuseDestination(t, publishOutbound().CheckURL(ctx, u), "platform's own addresses")
		}
	})
	t.Run("ziti on and the controller cannot be read: the target is refused, and the controller is asked once per retry interval", func(t *testing.T) {
		pinPublishGuard(t, dns(), &fakeNet{})
		pinPublishZiti(t, true)
		staleRouterHosts(t)
		var asked atomic.Int64
		pinPublishRouterSource(t, func() *ZitiManager { asked.Add(1); return nil })
		mustRefuseDestination(t, publishOutbound().CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
		mustRefuseDestination(t, publishOutbound().CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
		if n := asked.Load(); n != 1 {
			t.Fatalf("the controller was asked %d times within one retry interval, want 1", n)
		}
		moveGuardClock(t, publishRouterReadRetry)
		mustRefuseDestination(t, publishOutbound().CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
		if n := asked.Load(); n != 2 {
			t.Fatalf("the controller was asked %d times after the retry interval, want 2", n)
		}
	})
	t.Run("ziti off: the controller is not read for a judgement and a private target is accepted", func(t *testing.T) {
		pinPublishGuard(t, dns(), &fakeNet{})
		pinPublishZiti(t, false)
		staleRouterHosts(t)
		var asked atomic.Int64
		pinPublishRouterSource(t, func() *ZitiManager { asked.Add(1); return nil })
		if err := publishOutbound().CheckURL(ctx, "http://10.0.0.5/"); err != nil {
			t.Fatalf("with Ziti off, a private target was refused: %v", err)
		}
		if n := asked.Load(); n != 0 {
			t.Fatalf("with Ziti off the controller was asked %d times, want 0", n)
		}
	})
}

// A name that is allowed when it is saved and moves to the platform after that
// is not connected: the connection is checked again, and the checked address
// is the one dialled.
func TestATargetThatMovesToThePlatformAfterItWasSavedIsNotConnected(t *testing.T) {
	up, hits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "app") })
	dns := newFakeDNS(map[string]string{
		"moved.corp.example": "10.0.0.5",
		"db.corp.example":    "10.0.0.20",
	})
	nw := &fakeNet{}
	nw.route("10.0.0.5:8080", up)
	pinPublishGuard(t, dns, nw)
	withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")
	ctx := context.Background()
	u := "http://moved.corp.example:8080/"

	if err := publishOutbound().CheckURL(ctx, u); err != nil {
		t.Fatalf("at save time the private name was refused: %v", err)
	}
	resp, err := publishOutbound().Client(5 * time.Second).Get(u)
	if err != nil {
		t.Fatalf("the private target was not connected: %v", err)
	}
	// Read to the end, so that the connection is in the pool for closeIdle to
	// close: Close alone returns first and pools it in the background.
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if got := hits.Load(); got != 1 {
		t.Fatalf("the upstream was reached %d times, want once", got)
	}

	// Each refusal below is a new connection: the pooled one would be reused,
	// so the idle connections are closed first.
	for _, moved := range []struct{ addr, reason string }{
		{"127.0.0.1", "loopback"},
		{"10.0.0.20", "platform's own addresses"},
	} {
		dns.set("moved.corp.example", moved.addr)
		closeIdle(publishOutbound())
		dialsBefore := len(nw.dials())
		_, err := publishOutbound().Client(5 * time.Second).Get(u)
		mustRefuseDestination(t, err, moved.reason)
		if got := hits.Load(); got != 1 {
			t.Errorf("after the name moved to %s the upstream was reached again (%d hits)", moved.addr, got)
		}
		if d := nw.dials()[dialsBefore:]; len(d) != 0 {
			t.Errorf("after the name moved to %s the guard dialed %v", moved.addr, d)
		}
	}
}

func closeIdle(g *netutil.OutboundGuard) {
	if ci, ok := g.Transport().(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

// Discovery and the health check treat a redirect as the answer. Following it
// would let the upstream choose the next destination, and it would be dialled
// only if it passed the check again.
func TestARedirectFromAPublishedTargetIsNotFollowed(t *testing.T) {
	const openAPI = `{"openapi":"3.0.0","paths":{"/orders":{"get":{}}}}`
	var location string
	app, _ := countingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if location != "" {
			http.Redirect(w, r, location, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, openAPI)
	})
	allowed, allowedHits := countingServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, openAPI)
	})
	platform, platformHits := countingServer(t, nil)
	nw := &fakeNet{}
	nw.route("10.0.0.5:8080", app)
	nw.route("10.0.0.6:8080", allowed)
	nw.route("10.0.0.20:8080", platform)
	pinPublishGuard(t, newFakeDNS(map[string]string{
		"app.corp.example": "10.0.0.5",
		"db.corp.example":  "10.0.0.20",
	}), nw)
	withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")
	ctx := context.Background()
	base := "http://app.corp.example:8080"
	s := &Service{}

	// The answer itself: no redirect, the document is read.
	location = ""
	paths, err := s.discoverFromOpenAPI(ctx, base, "")
	if err != nil || len(paths) != 1 || paths[0].Path != "/orders" {
		t.Fatalf("the OpenAPI document was not read: %v, %v", paths, err)
	}

	for _, target := range []string{"http://10.0.0.6:8080/openapi.json", "http://10.0.0.20:8080/"} {
		t.Run(target, func(t *testing.T) {
			location = target
			allowedBefore, platformBefore := allowedHits.Load(), platformHits.Load()

			if paths, _ := s.discoverFromOpenAPI(ctx, base, ""); len(paths) != 0 {
				t.Errorf("OpenAPI discovery followed the redirect and read %v", paths)
			}
			if paths, _ := s.discoverFromSitemap(ctx, base); len(paths) != 0 {
				t.Errorf("sitemap discovery followed the redirect and read %v", paths)
			}
			if paths, _ := s.discoverFromHTMLCrawl(ctx, base); len(paths) != 0 {
				t.Errorf("HTML discovery followed the redirect and read %v", paths)
			}
			health := s.checkUpstreamHealth(ctx, base+"/")
			if health.StatusCode != http.StatusFound {
				t.Errorf("the health check reports %d, want the redirect itself (302)", health.StatusCode)
			}
			if allowedHits.Load() != allowedBefore || platformHits.Load() != platformBefore {
				t.Errorf("the redirect target was requested: allowed=%d platform=%d",
					allowedHits.Load()-allowedBefore, platformHits.Load()-platformBefore)
			}
		})
	}
}

// The connection test is not a port scanner of the platform.
func TestTheConnectionTestDoesNotScanThePlatform(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	var accepted atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	_, loopPort, _ := net.SplitHostPort(ln.Addr().String())

	nw := &fakeNet{}
	up, _ := countingServer(t, nil)
	nw.route("10.0.0.5:9000", up)
	pinPublishGuard(t, newFakeDNS(nil), nw)
	s := &Service{}
	ctx := context.Background()

	if res := s.testTCPConnectivity(ctx, "10.0.0.5", 9000); !res.Success {
		t.Errorf("a private address that is not the platform's was refused: %s", res.ErrorMessage)
	}
	port, _ := strconv.Atoi(loopPort)
	res := s.testTCPConnectivity(ctx, "127.0.0.1", port)
	if res.Success || !strings.Contains(res.ErrorMessage, "loopback") {
		t.Errorf("the loopback port answered as %+v, want a refusal naming loopback", res)
	}
	for _, d := range nw.dials() {
		if strings.HasPrefix(d, "127.0.0.1:") {
			t.Errorf("the guard dialled %s", d)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if n := accepted.Load(); n != 0 {
		t.Errorf("the platform's listener accepted %d connections", n)
	}
}

// mustRefuseDestination asserts that err is a refused destination whose reason
// names want.
func mustRefuseDestination(t *testing.T, err error, want string) {
	t.Helper()
	var de *netutil.DestinationError
	if !errors.As(err, &de) {
		t.Fatalf("want a refused destination (%s), got %v", want, err)
	}
	if !strings.Contains(de.Reason, want) {
		t.Errorf("refused as %q, want a reason naming %q", de.Reason, want)
	}
}

// Network resources are judged as before the builder was split: their router
// hosts must be fresh, and the publish builder does not need them with Ziti off.
func TestNetworkResourcesAreJudgedAsBeforeTheBuilderWasSplit(t *testing.T) {
	pinTargetGuard(t)
	staleRouterHosts(t)
	if g := targetGuard(); g.incomplete == "" {
		t.Error("network resources accepted a denylist without fresh router hosts")
	}
	if g := buildTargetGuard(true); g.incomplete == "" {
		t.Error("buildTargetGuard(true) is complete without fresh router hosts")
	}
	if g := buildTargetGuard(false); g.incomplete != "" {
		t.Errorf("buildTargetGuard(false) is incomplete (%s) although no router host is required", g.incomplete)
	}
}
