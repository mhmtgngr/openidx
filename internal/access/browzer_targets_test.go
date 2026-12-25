package access

import (
	"strings"
	"testing"
)

func TestBrowZerTargetUsesPerAppServiceAndScheme(t *testing.T) {
	routes := []browzerRouteInfo{
		{hostname: "psm.acme.example", toURL: "https://192.0.2.112:443", serviceName: "psm-zt", hostingMode: "direct", pathPrefix: "/"},
		{hostname: "netgraph.acme.example", toURL: "http://127.0.0.1:8088", serviceName: "openidx-Netgraph", hostingMode: "direct", pathPrefix: "/"},
	}
	got := buildBrowZerTargets(routes, "browzer.localtest.me", "https://openidx.acme.example", "browzer-client")
	byVHost := map[string]BrowZerTarget{}
	for _, tt := range got {
		byVHost[tt.VHost] = tt
	}
	if byVHost["psm.acme.example"].Service != "psm-zt" || byVHost["psm.acme.example"].Scheme != "https" {
		t.Fatalf("psm target wrong: %+v", byVHost["psm.acme.example"])
	}
	if byVHost["netgraph.acme.example"].Service != "openidx-Netgraph" || byVHost["netgraph.acme.example"].Scheme != "http" {
		t.Fatalf("netgraph target wrong: %+v", byVHost["netgraph.acme.example"])
	}
	if byVHost["psm.acme.example"].IDPIssuerURL != "https://openidx.acme.example" || byVHost["psm.acme.example"].IDPClientID != "browzer-client" {
		t.Fatalf("idp fields not propagated: %+v", byVHost["psm.acme.example"])
	}
	// A hop route yields scheme "http": the runtime→hop leg is plain HTTP,
	// demuxed by port (the runtime sends no SNI and Host:unknown).
	hop := buildBrowZerTargets([]browzerRouteInfo{
		{hostname: "hop.acme.example", toURL: "https://hop.acme.example", serviceName: "hop-zt", hostingMode: "hop", pathPrefix: "/"},
	}, "browzer.localtest.me", "https://openidx.acme.example", "browzer-client")
	if len(hop) != 1 || hop[0].Scheme != "http" {
		t.Fatalf("hop route must yield scheme http, got %+v", hop)
	}
}

func TestHopConfigPerAppPorts(t *testing.T) {
	routes := []browzerRouteInfo{
		{hostname: "psm.acme.example", toURL: "https://psm.acme.example", serviceName: "psm-zt", hostingMode: "hop"},
		{hostname: "netgraph.acme.example", toURL: "http://127.0.0.1:8088", serviceName: "openidx-Netgraph", hostingMode: "hop"},
		{hostname: "x.acme.example", toURL: "http://127.0.0.1:9000", serviceName: "x-zt", hostingMode: "direct"}, // not hop -> excluded
	}
	cfg := buildBrowZerHopConfig(routes, 8095)
	// sorted by service name: openidx-Netgraph -> 8095, psm-zt -> 8096
	if !strings.Contains(cfg, "listen 8095;") || !strings.Contains(cfg, "listen 8096;") {
		t.Fatalf("expected per-app ports 8095/8096:\n%s", cfg)
	}
	if strings.Contains(cfg, "listen 8095 ssl;") {
		t.Fatal("hop must be plain HTTP, no ssl listen")
	}
	if !strings.Contains(cfg, "proxy_set_header Host netgraph.acme.example;") {
		t.Fatal("netgraph Host rewrite missing")
	}
	if !strings.Contains(cfg, "proxy_set_header Host psm.acme.example;") {
		t.Fatal("psm Host rewrite missing")
	}
	if strings.Contains(cfg, "x.acme.example") {
		t.Fatal("non-hop route must be excluded")
	}
	// https upstream (psm) gets proxy_ssl; http upstream (netgraph) does not — check per block
	psmBlock := blockFor(cfg, "psm.acme.example")
	ngBlock := blockFor(cfg, "netgraph.acme.example")
	if !strings.Contains(psmBlock, "proxy_ssl_server_name on;") {
		t.Fatal("https upstream needs proxy_ssl")
	}
	if strings.Contains(ngBlock, "proxy_ssl_server_name on;") {
		t.Fatal("http upstream must NOT have proxy_ssl")
	}
}

// blockFor returns the substring of cfg for the server block whose
// proxy_set_header Host is host.
func blockFor(cfg, host string) string {
	marker := "proxy_set_header Host " + host + ";"
	i := strings.Index(cfg, marker)
	if i < 0 {
		return ""
	}
	start := strings.LastIndex(cfg[:i], "server {")
	end := strings.Index(cfg[i:], "}")
	if start < 0 {
		start = 0
	}
	if end < 0 {
		return cfg[start:]
	}
	return cfg[start : i+end]
}

func TestHopConfigEmitsLandingRedirect(t *testing.T) {
	routes := []browzerRouteInfo{
		{hostname: "netgraph.acme.example", toURL: "http://127.0.0.1:8088", serviceName: "openidx-Netgraph", hostingMode: "hop", landingPath: "/ui/"},
		{hostname: "root.acme.example", toURL: "http://127.0.0.1:9000", serviceName: "root-zt", hostingMode: "hop", landingPath: "/"},
	}
	cfg := buildBrowZerHopConfig(routes, 8095)
	ng := blockFor(cfg, "netgraph.acme.example")
	if !strings.Contains(ng, "location = / { return 302 /ui/; }") || !strings.Contains(ng, "absolute_redirect off;") {
		t.Fatalf("netgraph (landing /ui/) must emit the relative landing redirect:\n%s", ng)
	}
	root := blockFor(cfg, "root.acme.example")
	if strings.Contains(root, "return 302") {
		t.Fatal("a route with landing_path '/' must NOT emit a redirect")
	}
}

func TestHopConfigDisablesProxyRedirect(t *testing.T) {
	// nginx's default proxy_redirect rewrites the upstream's absolute Location
	// (https://<vhost>/...) back to the proxy's own address. The BrowZer runtime
	// sends Host: unknown on the overlay leg, so the default rewrite produces
	// http://unknown:<port>/... and breaks every server-issued redirect (the psm
	// login 302). The generated block must disable it.
	routes := []browzerRouteInfo{
		{hostname: "psm.acme.example", toURL: "https://psm.acme.example", serviceName: "psm-zt", hostingMode: "hop"},
		{hostname: "netgraph.acme.example", toURL: "http://127.0.0.1:8088", serviceName: "openidx-Netgraph", hostingMode: "hop"},
	}
	cfg := buildBrowZerHopConfig(routes, 8095)
	for _, host := range []string{"psm.acme.example", "netgraph.acme.example"} {
		if !strings.Contains(blockFor(cfg, host), "proxy_redirect off;") {
			t.Fatalf("%s hop block must disable proxy_redirect:\n%s", host, blockFor(cfg, host))
		}
	}
}

func TestAssignHopPortsDeterministic(t *testing.T) {
	m := assignHopPorts([]string{"psm-zt", "openidx-Netgraph"}, 8095)
	if m["openidx-Netgraph"] != 8095 || m["psm-zt"] != 8096 {
		t.Fatalf("got %v", m)
	}
}

func TestDedupRoutesByHost(t *testing.T) {
	// Multiple routes on one host collapse to a single canonical route (the
	// host-root wins); distinct hosts are preserved.
	in := []browzerRouteInfo{
		{hostname: "kibana-dev.acme.example", serviceName: "openidx-kibana-devadmin", pathPrefix: "/admin"},
		{hostname: "kibana-dev.acme.example", serviceName: "openidx-kibana-dev", pathPrefix: "/"},
		{hostname: "kibana-dev.acme.example", serviceName: "openidx-kibana-devapi", pathPrefix: "/api"},
		{hostname: "psm.acme.example", serviceName: "openidx-PSM", pathPrefix: "/"},
	}
	out := dedupRoutesByHost(in, nil)
	if len(out) != 2 {
		t.Fatalf("expected 2 routes (one per host), got %d", len(out))
	}
	byHost := map[string]browzerRouteInfo{}
	for _, r := range out {
		byHost[r.hostname] = r
	}
	if byHost["kibana-dev.acme.example"].serviceName != "openidx-kibana-dev" {
		t.Fatalf("host-root route must win, got %q", byHost["kibana-dev.acme.example"].serviceName)
	}
	if _, ok := byHost["psm.acme.example"]; !ok {
		t.Fatal("distinct host psm.acme.example must be preserved")
	}
}
