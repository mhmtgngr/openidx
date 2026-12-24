package access

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/openidx/openidx/internal/common/config"
)

// Every platform setting names hosts to protect, in whatever form it is written.
func TestThePlatformsSentinelsAndAKeywordDatabaseStringAreProtected(t *testing.T) {
	dns := newFakeDNS(map[string]string{
		"app.corp.example": "10.0.0.5",
		"s1.corp.example":  "10.0.0.41",
		"s2.corp.example":  "10.0.0.42",
		"pg.corp.example":  "10.0.0.43",
		"pg2.corp.example": "10.0.0.44",
	})
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t)
	setPublishPlatform(&config.Config{
		RedisSentinelAddresses: "s1.corp.example:26379, s2.corp.example:26379",
		DatabaseURL:            "host=pg.corp.example,pg2.corp.example port=5432 user=oidx dbname=oidx sslmode=disable",
		DatabaseBypassURL:      "this is not a connection string",
	}, zap.NewNop())
	ctx := context.Background()
	if err := publishOutbound().CheckURL(ctx, "http://app.corp.example/"); err != nil {
		t.Fatalf("an application's own address: %v", err)
	}
	for _, a := range []string{"10.0.0.41", "10.0.0.42", "10.0.0.43", "10.0.0.44"} {
		mustRefuseDestination(t, publishOutbound().CheckURL(ctx, "http://"+a+"/"), "platform's own addresses")
	}
}

type slowResolver struct {
	delay   time.Duration
	mu      sync.Mutex
	started int
	block   chan struct{}
}

func (r *slowResolver) LookupNetIP(ctx context.Context, _ string, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	r.started++
	block := r.block
	r.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	time.Sleep(r.delay)
	return []netip.Addr{netip.MustParseAddr("10.0.0.50")}, nil
}

// Looking the platform's names up does not make every judgement wait in line.
func TestPlatformNamesAreLookedUpTogetherAndNobodyQueuesBehindARefresh(t *testing.T) {
	prev := publishPlatformResolver
	prevNow := guardNow
	t.Cleanup(func() { publishPlatformResolver, guardNow = prev, prevNow; resetPublishPlatformCache() })
	r := &slowResolver{delay: 300 * time.Millisecond}
	publishPlatformResolver = r
	resetPublishPlatformCache()
	names := []string{"a.corp.example", "b.corp.example", "c.corp.example", "d.corp.example", "e.corp.example"}

	start := time.Now()
	if addrs, problem := platformAddrs(names); problem != "" || len(addrs) == 0 {
		t.Fatalf("first lookup: %v %q", addrs, problem)
	}
	if took := time.Since(start); took > 900*time.Millisecond {
		t.Errorf("five names took %v: they are looked up one after another", took)
	}

	// The answer is stale and the refresh hangs. Another judgement is answered
	// with the last good list at once.
	later := time.Now().Add(publishPlatformTTL + time.Second)
	guardNow = func() time.Time { return later }
	block := make(chan struct{})
	r.mu.Lock()
	r.block = block
	r.mu.Unlock()
	refreshed := make(chan struct{})
	go func() { defer close(refreshed); platformAddrs(names) }()
	time.Sleep(100 * time.Millisecond)
	start = time.Now()
	addrs, problem := platformAddrs(names)
	if took := time.Since(start); took > 100*time.Millisecond || problem != "" || len(addrs) == 0 {
		t.Errorf("during a refresh: %v %q after %v, want the last good list at once", addrs, problem, took)
	}
	close(block)
	<-refreshed

	// Refused: with no good answer for a name, a failed lookup leaves the list
	// incomplete.
	dns := newFakeDNS(nil)
	dns.fail("new.corp.example")
	publishPlatformResolver = dns
	if _, problem := platformAddrs(append([]string{"new.corp.example"}, names...)); problem == "" {
		t.Error("a name never looked up successfully did not make the list incomplete")
	}
}

// A database connection string that cannot be read is said once, by the service
// as it starts, and never printed. One that can be read is not mentioned.
func TestAnUnreadableDatabaseStringIsReportedOnceAtStartWithoutItsPassword(t *testing.T) {
	pinPublishGuard(t, newFakeDNS(nil), &fakeNet{})
	withPlatformHosts(t)
	clearSaid := func() {
		publishDSNUnread.Delete("DATABASE_URL")
		publishDSNUnread.Delete("DATABASE_BYPASS_URL")
	}
	clearSaid()
	t.Cleanup(clearSaid)

	core, logs := observer.New(zap.WarnLevel)
	svc := &Service{logger: zap.New(core), config: &config.Config{
		DatabaseURL:       "host=10.0.0.43 port=5432 user=oidx password=hunter2 dbname=oidx sslmode=disable",
		DatabaseBypassURL: "host=10.0.0.44 port=notaport password=hunter2",
	}}
	said := func() []observer.LoggedEntry {
		return logs.FilterMessageSnippet("database connection string was not understood").All()
	}
	RegisterRoutes(gin.New(), svc)
	RegisterRoutes(gin.New(), svc)
	got := said()
	if len(got) != 1 {
		t.Fatalf("warnings: %d, want one", len(got))
	}
	if f := got[0].ContextMap(); f["setting"] != "DATABASE_BYPASS_URL" {
		t.Errorf("the warning names %v", f["setting"])
	}
	for _, e := range logs.All() {
		if strings.Contains(e.Message, "hunter2") {
			t.Errorf("the password is in the log: %s", e.Message)
		}
		for _, v := range e.ContextMap() {
			if s, ok := v.(string); ok && strings.Contains(s, "hunter2") {
				t.Errorf("the password is in the log: %s", s)
			}
		}
	}
}
