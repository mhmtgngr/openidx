package access

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/openidx/openidx/internal/common/config"
)

// declarePublishHosts registers list as PUBLISH_PLATFORM_HOSTS for one test.
func declarePublishHosts(t *testing.T, list string, logger *zap.Logger) {
	t.Helper()
	withPlatformHosts(t)
	declaredOnlyHosts.Clear()
	t.Cleanup(declaredOnlyHosts.Clear)
	setPublishPlatform(&config.Config{PublishPlatformHosts: list}, logger)
}

func urlHostname(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Hostname()
}

// The hosts an install declares are refused as targets by name and by every
// address they resolve to; any other host is not.
func TestADeclaredPlatformHostIsRefusedByNameAndByAddress(t *testing.T) {
	dns := newFakeDNS(map[string]string{
		"etcd":             "10.0.0.60",
		"etcd.alias.test":  "10.0.0.60",
		"app.corp.example": "10.0.0.5",
	})
	nw := &fakeNet{}
	pinPublishGuard(t, dns, nw)
	core, logs := observer.New(zap.WarnLevel)
	declarePublishHosts(t, " etcd, http://Admin-API:8005/ , 10.0.0.61,later-service,,198.51.100.0/24", zap.New(core))
	ctx := context.Background()
	g := publishOutbound()

	for _, u := range []string{
		"http://etcd:2379/", "http://ETCD.:2379/", "http://etcd.alias.test/", "http://10.0.0.60/",
		"http://admin-api:8005/", "http://10.0.0.61/",
		// Declared but not resolving: refused by name.
		"http://later-service/",
	} {
		mustRefuseDestination(t, g.CheckURL(ctx, u), "platform's own addresses")
		if _, err := g.DialContext(ctx, "tcp", net.JoinHostPort(urlHostname(t, u), "80")); err == nil {
			t.Errorf("%s was connected", u)
		}
	}
	if _, err := emitAddress(ctx, "etcd", "etcd 10.0.0.5"); err == nil {
		t.Error("a declared name with an older pinned address was written out")
	}
	if d := nw.dials(); len(d) != 0 {
		t.Errorf("a declared host was dialed: %v", d)
	}
	for _, u := range []string{"http://app.corp.example/", "http://10.0.0.5/"} {
		if err := g.CheckURL(ctx, u); err != nil {
			t.Errorf("%s is not declared and was refused: %v", u, err)
		}
	}
	if logs.FilterMessageSnippet("PUBLISH_PLATFORM_HOSTS").Len() != 1 {
		t.Errorf("a network in the list was not reported: %v", logs.All())
	}

	// A declared name is looked up again later, and then refused by address.
	dns.set("later-service", "10.0.0.62")
	moveGuardClock(t, publishPlatformTTL)
	mustRefuseDestination(t, g.CheckURL(ctx, "http://10.0.0.62/"), "platform's own addresses")
}

// A declared service that is not running can answer a lookup with a failure
// rather than "no such host". That does not stop every other target; the last
// address it had stays refused.
func TestADeclaredHostWhoseLookupFailsDoesNotRefuseEveryTarget(t *testing.T) {
	dns := newFakeDNS(map[string]string{"grafana": "10.0.0.63", "app.corp.example": "10.0.0.5"})
	dns.fail("never-started")
	pinPublishGuard(t, dns, &fakeNet{})
	declarePublishHosts(t, "grafana,never-started", zap.NewNop())
	ctx := context.Background()
	g := publishOutbound()
	mustRefuseDestination(t, g.CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
	moveGuardClock(t, declaredGrace)
	if err := g.CheckURL(ctx, "http://10.0.0.5/"); err != nil {
		t.Fatalf("a declared name that was never resolved refused another target: %v", err)
	}
	mustRefuseDestination(t, g.CheckURL(ctx, "http://10.0.0.63/"), "platform's own addresses")
	mustRefuseDestination(t, g.CheckURL(ctx, "http://never-started/"), "platform's own addresses")

	dns.fail("grafana")
	moveGuardClock(t, denylistMaxAge+publishPlatformTTL)
	if err := g.CheckURL(ctx, "http://10.0.0.5/"); err != nil {
		t.Fatalf("a declared service that stopped refused another target: %v", err)
	}
	mustRefuseDestination(t, g.CheckURL(ctx, "http://10.0.0.63/"), "platform's own addresses")
}

// Just after start a declared name whose lookup fails may be a running service:
// targets are refused while the lookup is retried, the failure is logged once,
// and the service's address is refused as soon as it is known.
func TestADeclaredHostNotYetAnsweredRefusesTargetsForAWhile(t *testing.T) {
	dns := newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"})
	dns.fail("etcd")
	pinPublishGuard(t, dns, &fakeNet{})
	core, logs := observer.New(zap.WarnLevel)
	declarePublishHosts(t, "etcd", zap.New(core))
	ctx := context.Background()
	g := publishOutbound()
	mustRefuseDestination(t, g.CheckURL(ctx, "http://10.0.0.60:2379/"), "unverifiable")
	moveGuardClock(t, declaredRetry)
	mustRefuseDestination(t, g.CheckURL(ctx, "http://10.0.0.60:2379/"), "unverifiable")

	dns.set("etcd", "10.0.0.60")
	dns.recover("etcd")
	moveGuardClock(t, declaredRetry)
	deadline := time.Now().Add(5 * time.Second)
	var err error
	for {
		// The retry is not waited for.
		if err = g.CheckURL(ctx, "http://10.0.0.60:2379/"); err != nil && strings.Contains(err.Error(), "own addresses") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the address was not refused once the name answered: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := g.CheckURL(ctx, "http://10.0.0.5/"); err != nil {
		t.Errorf("an ordinary target was refused after the name answered: %v", err)
	}
	if n := logs.FilterMessageSnippet("could not be looked up").Len(); n != 1 {
		t.Errorf("the failed lookup was logged %d times, want once", n)
	}
}

// Declared services that are not running, behind a resolver that does not answer
// for them, do not hold judgements up.
func TestDeclaredHostsThatDoNotAnswerDoNotHoldJudgementsUp(t *testing.T) {
	pinPublishGuard(t, newFakeDNS(nil), &fakeNet{})
	prevNow := guardNow
	t.Cleanup(func() { guardNow = prevNow })
	r := &slowResolver{block: make(chan struct{})}
	publishPlatformResolver = r
	names := make([]string, 80)
	for i := range names {
		names[i] = fmt.Sprintf("absent-%02d", i)
	}
	declarePublishHosts(t, strings.Join(names, ","), zap.NewNop())

	// Just after start: refused, after at most one lookup's timeout.
	start := time.Now()
	if _, problem := platformAddrs(names); problem == "" {
		t.Error("judged complete before any declared name answered")
	}
	if took := time.Since(start); took > platformLookupTimeout+time.Second {
		t.Errorf("the first judgement took %v", took)
	}
	// Later: judged at once, again and again.
	for i := 1; i <= 3; i++ {
		moveGuardClock(t, declaredGrace+time.Duration(i)*publishPlatformTTL)
		start = time.Now()
		if _, problem := platformAddrs(names); problem != "" {
			t.Errorf("judgement %d after the grace period: %q", i, problem)
		}
		if took := time.Since(start); took > 500*time.Millisecond {
			t.Errorf("judgement %d took %v: it waited for names that do not answer", i, took)
		}
	}
	close(r.block)
}

// A host the service is itself configured to dial keeps the stricter rule when
// it is declared too: while it cannot be looked up, targets are refused.
func TestADeclaredHostTheServiceDialsItselfStillFailsClosed(t *testing.T) {
	dns := newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"})
	dns.fail("redis")
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t)
	declaredOnlyHosts.Clear()
	t.Cleanup(declaredOnlyHosts.Clear)
	setPublishPlatform(&config.Config{RedisURL: "redis://redis:6379", PublishPlatformHosts: "redis"}, zap.NewNop())
	mustRefuseDestination(t, publishOutbound().CheckURL(context.Background(), "http://10.0.0.5/"), "unverifiable")
}

// A route save and a publish are refused when their target is a declared host.
func TestSavingAndPublishingADeclaredPlatformHostIsRefused(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	dns := newFakeDNS(map[string]string{"etcd": "10.0.0.60", "app.corp.example": "10.0.0.5"})
	pinPublishGuard(t, dns, &fakeNet{})
	declarePublishHosts(t, "etcd", zap.NewNop())
	admin := e.caller(f.adminA, f.orgA, "admin")

	try := func(label, address string, wantRefused bool) {
		t.Helper()
		name := label + "-" + f.suffix
		host := name + ".example.test"
		code, body := e.do(admin, http.MethodPost, "/api/v1/access/routes",
			`{"name":"`+name+`","from_url":"https://`+host+`","to_url":"`+address+`"}`)
		var appID string
		if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO published_apps (name, target_url, status, org_id)
			VALUES ($1, $2, 'discovered', $3::uuid) RETURNING id::text`, "app-"+name, address, f.orgA).Scan(&appID); err != nil {
			t.Fatalf("seed app: %v", err)
		}
		pubCode, pubBody := e.do(admin, http.MethodPost, "/api/v1/access/apps/"+appID+"/publish-app",
			`{"public_host":"pub-`+host+`"}`)
		var routes int
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT COUNT(*) FROM proxy_routes WHERE to_url=$1 AND org_id=$2::uuid
			AND from_url IN ($3, $4)`, address, f.orgA, "https://"+host, "https://pub-"+host).Scan(&routes); err != nil {
			t.Fatalf("count: %v", err)
		}
		if wantRefused {
			for what, got := range map[string]string{"save": fmt.Sprint(code, body), "publish": fmt.Sprint(pubCode, pubBody)} {
				if !strings.HasPrefix(got, "400") || !strings.Contains(got, `"target_refused"`) {
					t.Errorf("%s %s of %s: %s, want 400 target_refused", label, what, address, got)
				}
			}
			if routes != 0 {
				t.Errorf("%s: %d routes written for a refused target", label, routes)
			}
			return
		}
		if code >= 300 || pubCode >= 300 {
			t.Errorf("%s of %s: save %d %s, publish %d %s, want both accepted", label, address, code, body, pubCode, pubBody)
		}
	}
	try("byname", "http://etcd:2379", true)
	try("byaddr", "http://10.0.0.60:2379", true)
	try("other", "http://app.corp.example:8080", false)
}

// The names are looked up when the service starts, so the first administrator
// to publish something later is not refused while they are looked up.
func TestWarmingLooksTheDeclaredNamesUpBeforeTheFirstPublish(t *testing.T) {
	dns := newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"})
	dns.fail("never-started")
	pinPublishGuard(t, dns, &fakeNet{})
	declarePublishHosts(t, "never-started", zap.NewNop())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	WarmPublishPlatform(ctx)
	moveGuardClock(t, declaredGrace)
	if err := publishOutbound().CheckURL(context.Background(), "http://10.0.0.5/"); err != nil {
		t.Fatalf("the first publish after the grace period was refused: %v", err)
	}
}

// The configuration names a controller and a BrowZer router on every install.
// Where the overlay is off neither runs, and a resolver may fail for them rather
// than answer "no such host": that must not refuse every target. Once the
// overlay is in use, the controller is a host the service dials.
func TestOverlayHostsDoNotRefuseEveryTargetWhileTheOverlayIsOff(t *testing.T) {
	dns := newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"})
	dns.fail("ziti-controller")
	dns.fail("browzer-router")
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t)
	clearKinds := func() { declaredOnlyHosts.Clear(); overlayHosts.Clear() }
	clearKinds()
	t.Cleanup(clearKinds)
	wasOff := publishZitiOff.Load()
	t.Cleanup(func() { publishZitiOff.Store(wasOff) })
	core, logs := observer.New(zap.WarnLevel)
	cfg := &config.Config{ZitiCtrlURL: "https://ziti-controller:1280", BrowZerRouterHost: "browzer-router"}
	setPublishPlatform(cfg, zap.New(core))
	ctx := context.Background()
	g := publishOutbound()

	noteZitiEnabled(false)
	mustRefuseDestination(t, g.CheckURL(ctx, "http://10.0.0.5/"), "unverifiable")
	moveGuardClock(t, declaredGrace)
	if err := g.CheckURL(ctx, "http://10.0.0.5/"); err != nil {
		t.Fatalf("the overlay is off, and its hosts refused another target: %v", err)
	}
	for _, u := range []string{"https://ziti-controller:1280/", "http://browzer-router/"} {
		mustRefuseDestination(t, g.CheckURL(ctx, u), "platform's own addresses")
	}

	noteZitiEnabled(true)
	names := []string{"ziti-controller"}
	moveGuardClock(t, declaredGrace+publishPlatformTTL)
	if _, problem := platformAddrs(names); problem == "" {
		t.Error("the overlay is in use and its controller cannot be looked up, but the addresses count as known")
	}
	if n := logs.FilterField(zap.String("host", "ziti-controller")).Len(); n != 1 {
		t.Errorf("the controller's failed lookup was logged %d times, want once", n)
	}
	noteZitiEnabled(false)
	if _, problem := platformAddrs(names); problem != "" {
		t.Errorf("the overlay went off again: %q", problem)
	}
}

// A host the service dials for another reason keeps the stricter rule when it is
// the controller's host too.
func TestAnOverlayHostTheServiceDialsAnywayStillFailsClosed(t *testing.T) {
	dns := newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"})
	dns.fail("shared")
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t)
	clearKinds := func() { declaredOnlyHosts.Clear(); overlayHosts.Clear() }
	clearKinds()
	t.Cleanup(clearKinds)
	wasOff := publishZitiOff.Load()
	t.Cleanup(func() { publishZitiOff.Store(wasOff) })
	setPublishPlatform(&config.Config{RedisURL: "redis://shared:6379", ZitiCtrlURL: "https://shared:1280"}, zap.NewNop())
	noteZitiEnabled(false)
	moveGuardClock(t, declaredGrace)
	mustRefuseDestination(t, publishOutbound().CheckURL(context.Background(), "http://10.0.0.5/"), "unverifiable")
}
