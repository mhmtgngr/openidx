package access

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

// The hop file holds one port for each hop route, and the reconciler moves the
// ports whatever the guard can say. So the file is always written with every
// route on its port: a route that has no checked address answers 502 (and is
// tried again), one checked earlier keeps that address.
func TestTheHopConfigurationIsWrittenWhileATargetCannotBeJudged(t *testing.T) {
	f := newAdminGateFixture(t)
	ctx := context.Background()
	a, b, c := "rja-"+f.suffix, "rjb-"+f.suffix, "rjc-"+f.suffix
	dns := newFakeDNS(map[string]string{
		"a.corp.example":  "10.0.0.5",
		"b.corp.example":  "10.0.0.6",
		"c.corp.example":  "10.0.0.8",
		"db.corp.example": "10.0.0.20",
	})
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")
	prevAfter := publishRejudgeAfter
	publishRejudgeAfter = 20 * time.Millisecond
	t.Cleanup(func() { publishRejudgeAfter = prevAfter })

	seed := func(name, app string) {
		t.Helper()
		if _, err := f.db.Pool.Exec(f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth, enabled,
				ziti_enabled, browzer_enabled, ziti_service_name, hosting_mode)
			VALUES ($1::uuid, $2, $3, $4, true, true, true, true, $2, 'hop')`,
			f.orgA, name, "https://"+name+".example.test", "http://"+app+".corp.example"); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	seed(a, "a")
	seed(b, "b")

	path := filepath.Join(t.TempDir(), "hop.conf")
	tm := NewBrowZerTargetManager(f.db, zap.NewNop(), "")
	tm.SetHopConfigPath(path)
	t.Cleanup(tm.stopRejudge)
	block := func(raw, name string) string {
		for _, blk := range strings.Split(raw, "\nserver {") {
			if strings.Contains(blk, "Host "+name+".example.test;") || strings.Contains(blk, "# "+name+".example.test\n") {
				return blk
			}
		}
		return ""
	}
	read := func() string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read hop config: %v", err)
		}
		return string(raw)
	}
	unjudged := func(name, blk string) {
		t.Helper()
		if !strings.Contains(blk, "listen ") || !strings.Contains(blk, "return 502;") || strings.Contains(blk, "proxy_pass") {
			t.Errorf("%s: want a port that answers 502, got:\n%s", name, blk)
		}
	}

	// The application's own name cannot be looked up, and none was checked before.
	dns.fail("b.corp.example")
	if err := tm.WriteBrowZerHopConfig(ctx); err != nil {
		t.Fatalf("write: %v", err)
	}
	if blk := block(read(), a); !strings.Contains(blk, "proxy_pass http://10.0.0.5;") {
		t.Errorf("the checked route:\n%s", blk)
	}
	unjudged(b, block(read(), b))

	// It comes back, and the file is written again without any other event.
	dns.recover("b.corp.example")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(block(read(), b), "proxy_pass http://10.0.0.6;") {
		if time.Now().After(deadline) {
			t.Fatalf("the route was not tried again:\n%s", block(read(), b))
		}
		time.Sleep(20 * time.Millisecond)
	}
	tm.stopRejudge()

	// Now the platform's addresses cannot be known. A route is removed: the
	// file is still written, and the other keeps the address it was checked at.
	// A route never checked answers 502.
	dns.fail("db.corp.example")
	resetPublishPlatformCache()
	if _, err := f.db.Pool.Exec(f.ctx, `DELETE FROM proxy_routes WHERE name = $1`, a); err != nil {
		t.Fatalf("delete: %v", err)
	}
	seed(c, "c")
	if err := tm.WriteBrowZerHopConfig(ctx); err != nil {
		t.Fatalf("write while unjudged: %v", err)
	}
	raw := read()
	if block(raw, a) != "" {
		t.Errorf("the removed route is still in the file:\n%s", block(raw, a))
	}
	if blk := block(raw, b); !strings.Contains(blk, "proxy_pass http://10.0.0.6;") {
		t.Errorf("the route checked earlier:\n%s", blk)
	}
	unjudged(c, block(raw, c))
	if strings.Contains(raw, "c.corp.example") {
		t.Errorf("an unchecked name is in the file:\n%s", raw)
	}
	// The router file does not carry hop routes and is not held back by them.
	if _, err := tm.GenerateBrowZerRouterConfig(ctx); err != nil {
		t.Errorf("router config: %v", err)
	}
}
