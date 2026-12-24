package netutil

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

// An IPv6 zone id makes an address compare unequal to every prefix and to the
// same address without it, so a zoned address is refused before it is
// classified and before the allowlist is asked.
func TestAnAddressWithAZoneIsRefused(t *testing.T) {
	ctx := context.Background()
	allow, err := ParseAllowlist("fd00::/8,*.corp.example,zoned.example.test")
	if err != nil {
		t.Fatal(err)
	}
	var dialed []string
	g := NewOutboundGuard(allow).WithProxy(nil).
		WithResolver(ResolverFunc(func(_ context.Context, _, host string) ([]netip.Addr, error) {
			switch host {
			case "zoned.example.test", "other.example.test":
				return []netip.Addr{netip.MustParseAddr("2606:4700::1111%eth0")}, nil
			}
			return []netip.Addr{netip.MustParseAddr("2606:4700::1111")}, nil
		})).
		WithDialer(func(_ context.Context, _, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			return nil, errors.New("no network in the test")
		})

	for _, host := range []string{
		"2606:4700::1111%eth0", // public
		"fd00::1%eth0",         // allowlisted
		"fd00::1%x.corp.example",
		"64:ff9b::7f00:1%1",
		"zoned.example.test", // resolves with a zone, and is allowlisted by name
		"other.example.test",
	} {
		if _, err := g.Addrs(ctx, host); !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("Addrs(%q) = %v, want a refusal", host, err)
		}
		if _, err := g.DialContext(ctx, "tcp", net.JoinHostPort(host, "80")); !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("DialContext(%q) = %v, want a refusal", host, err)
		}
	}
	for _, u := range []string{"http://[2606:4700::1111%25eth0]/", "http://[fd00::1%25eth0]:8080/", "http://[fd00::1%25x.corp.example]/"} {
		if err := g.CheckURL(ctx, u); !errors.Is(err, ErrDestinationNotAllowed) {
			t.Errorf("CheckURL(%q) = %v, want a refusal", u, err)
		}
	}
	if len(dialed) != 0 {
		t.Errorf("a zoned address was dialed: %v", dialed)
	}

	for _, u := range []string{"http://[2606:4700::1111]/", "http://public.example.test/"} {
		if err := g.CheckURL(ctx, u); err != nil {
			t.Errorf("CheckURL(%q) = %v, want it accepted", u, err)
		}
	}
	_, _ = g.DialContext(ctx, "tcp", "[2606:4700::1111]:80")
	if len(dialed) != 1 || dialed[0] != "[2606:4700::1111]:80" {
		t.Errorf("an unzoned public address was not dialed: %v", dialed)
	}
}

// A host classifier refuses a name by what it is called, before it is looked up
// and whatever the allowlist says.
func TestAHostClassifierRefusesANameBeforeItIsLookedUp(t *testing.T) {
	ctx := context.Background()
	allow, err := ParseAllowlist("store.example.test")
	if err != nil {
		t.Fatal(err)
	}
	g := NewOutboundGuard(allow).WithProxy(nil).
		WithResolver(ResolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		})).
		WithHostClassifier(func(host string) string {
			if host == "store.example.test" {
				return "a reserved name"
			}
			return ""
		})
	if err := g.CheckURL(ctx, "http://store.example.test/"); !errors.Is(err, ErrDestinationNotAllowed) {
		t.Errorf("CheckURL = %v, want a refusal", err)
	}
	if _, err := g.Addrs(ctx, "store.example.test."); !errors.Is(err, ErrDestinationNotAllowed) {
		t.Errorf("Addrs = %v, want a refusal", err)
	}
	if err := g.CheckURL(ctx, "http://app.example.test/"); err != nil {
		t.Errorf("another name: %v", err)
	}
}
