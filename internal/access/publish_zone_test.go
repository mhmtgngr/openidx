package access

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

// A zone id on an IPv6 address does not take it out of what the publish guard
// refuses, at save, in what is written for another component, or at dial.
func TestAPublishTargetWithAZoneIsRefusedEverywhere(t *testing.T) {
	dns := newFakeDNS(map[string]string{
		"db.corp.example":    "fd00:20::20",
		"zoned.corp.example": "fd00:20::20%eth0",
		"pub.corp.example":   "2606:4700::1111%eth0",
	})
	nw := &fakeNet{}
	pinPublishGuard(t, dns, nw)
	withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")
	orig := hostInterfaces
	hostInterfaces = func() ([]ifaceAddr, error) {
		return []ifaceAddr{{name: "eth0", prefix: netip.MustParsePrefix("fd00:20::40/64")}}, nil
	}
	t.Cleanup(func() { hostInterfaces = orig })
	ctx := context.Background()

	refused := []string{
		"fd00:20::20",      // a platform address
		"fd00:20::40",      // this service's own interface
		"fec0::1",          // a reserved prefix
		"100::1",           // a reserved prefix
		"64:ff9b::7f00:1",  // loopback inside an IPv4-embedding form
		"2002:7f00:1::1",   // the same, 6to4
		"::ffff:127.0.0.1", // the same, mapped
		"fd00:ec2::254",    // cloud metadata
	}
	var hosts []string
	for _, a := range refused {
		hosts = append(hosts, a+"%eth0", a+"%1")
	}
	hosts = append(hosts, "zoned.corp.example", "pub.corp.example", "2606:4700::1111%eth0")

	for _, h := range hosts {
		u := "http://" + net.JoinHostPort(strings.Replace(h, "%", "%25", 1), "8080") + "/"
		if _, err := url.Parse(u); err != nil {
			t.Fatalf("test URL %q: %v", u, err)
		}
		if err := publishOutbound().CheckURL(ctx, u); err == nil {
			t.Errorf("save: %s was accepted", u)
		}
		if _, err := judgePublishTarget(ctx, u); err == nil {
			t.Errorf("save with pin: %s was accepted", u)
		}
		if got, err := emitAddress(ctx, h, ""); err == nil {
			t.Errorf("emit: %s was written as %s", h, got)
		}
		if got, err := emitAddress(ctx, "app.corp.example", "app.corp.example "+h); err == nil {
			if _, perr := netip.ParseAddr(h); perr == nil {
				t.Errorf("emit: the pinned address %s was written as %s", h, got)
			}
		}
		if _, err := publishOutbound().DialContext(ctx, "tcp", net.JoinHostPort(h, "8080")); err == nil {
			t.Errorf("dial: %s was connected", h)
		}
	}
	for _, a := range refused {
		zoned := netip.MustParseAddr(a).WithZone("eth0")
		if zoned.Zone() == "" {
			continue // a mapped address cannot carry one
		}
		if publishClassify(zoned) == "" {
			t.Errorf("publishClassify accepted %s", zoned)
		}
		if targetGuard().checkAddr("target", zoned) == nil {
			t.Errorf("checkAddr accepted %s", zoned)
		}
	}
	if d := nw.dials(); len(d) != 0 {
		t.Errorf("a zoned target was dialed: %v", d)
	}

	const public = "2606:4700::1111"
	if err := publishOutbound().CheckURL(ctx, "http://["+public+"]/"); err != nil {
		t.Errorf("a public IPv6 address was refused: %v", err)
	}
	if got, err := emitAddress(ctx, public, ""); err != nil || got != public {
		t.Errorf("emit of a public IPv6 address: %q %v", got, err)
	}
	_, _ = publishOutbound().DialContext(ctx, "tcp", "["+public+"]:8080")
	if d := nw.dials(); len(d) != 1 || d[0] != "["+public+"]:8080" {
		t.Errorf("a public IPv6 address was not dialed: %v", d)
	}
}
