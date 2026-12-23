package docker

// Body, header and timeout limits of the application-host edges (design slice
// 3b, C4 and acceptance A1 to A5 at the edge). The lite and the production
// templates each hold their application blocks; the limits of the console's
// own blocks stay where they are. String and block checks, as in
// nginx_test.go; the rendered templates are checked by nginx -t by hand.

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// serverBlocks returns the text of each top-level server { ... } block of an
// nginx configuration, braces matched, so nested location blocks stay inside.
func serverBlocks(t *testing.T, conf string) []string {
	t.Helper()
	var out []string
	for _, loc := range regexp.MustCompile(`(?m)^\s*server\s*\{`).FindAllStringIndex(conf, -1) {
		depth := 0
		for i := loc[1] - 1; i < len(conf); i++ {
			switch conf[i] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				out = append(out, conf[loc[0]:i+1])
				break
			}
		}
	}
	return out
}

// directiveSecs returns the number of seconds of the first directive name in
// block, which must be written in whole seconds.
func directiveSecs(t *testing.T, block, name string) int {
	t.Helper()
	m := regexp.MustCompile(`(?m)^\s*` + name + `\s+(\d+)s;`).FindStringSubmatch(block)
	if m == nil {
		t.Fatalf("%s is not set in the block", name)
	}
	secs, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return secs
}

// checkAppsBlockLimits holds one application block to the edge limits the
// design's acceptance needs: a header line of 32 KiB and a request of 64 KiB of
// headers pass nginx's own limits, a 1 GB body passes, and the timeouts cover a
// 10 minute event stream, a 6 minute silent WebSocket and a first byte of 40 s.
func checkAppsBlockLimits(t *testing.T, name, block string) {
	t.Helper()
	if !regexp.MustCompile(`(?m)^\s*client_header_buffer_size\s+4k;`).MatchString(block) {
		t.Errorf("%s: client_header_buffer_size must be 4k (the 1 KiB default cannot hold a 32 KiB header)", name)
	}
	if !regexp.MustCompile(`(?m)^\s*large_client_header_buffers\s+4\s+64k;`).MatchString(block) {
		t.Errorf("%s: large_client_header_buffers must be 4 64k, so 32 KiB of headers are read", name)
	}
	if !regexp.MustCompile(`(?m)^\s*client_max_body_size\s+1g;`).MatchString(block) {
		t.Errorf("%s: client_max_body_size must be 1g", name)
	}
	if !regexp.MustCompile(`(?m)^\s*client_body_timeout\s+60s;`).MatchString(block) {
		t.Errorf("%s: client_body_timeout must be 60s (an idle bound, not a total)", name)
	}
	if send := directiveSecs(t, block, "send_timeout"); send < 900 {
		t.Errorf("%s: send_timeout %ds is shorter than a 15 minute quiet stream needs", name, send)
	}
}

// TestLiteAppsBlocksCarryTheEdgeLimits: the lite install's application blocks
// (the 444 default and the wildcard) hold the header and body limits, and the
// wildcard block the timeouts and the response buffers of the upstream's
// headers.
func TestLiteAppsBlocksCarryTheEdgeLimits(t *testing.T) {
	conf := readAppsFile(t, "nginx/apps.lite.conf.template")
	blocks := serverBlocks(t, conf)
	if len(blocks) != 2 {
		t.Fatalf("the lite template has %d server blocks, want the 444 default and the wildcard", len(blocks))
	}
	for i, b := range blocks {
		if !regexp.MustCompile(`(?m)^\s*client_header_buffer_size\s+4k;`).MatchString(b) ||
			!regexp.MustCompile(`(?m)^\s*large_client_header_buffers\s+4\s+64k;`).MatchString(b) {
			t.Errorf("lite server block %d carries no 32 KiB header limit", i)
		}
	}
	wild := blocks[1]
	if !strings.Contains(wild, "server_name *.@APPS_DOMAIN@;") {
		t.Fatalf("the second lite block is not the wildcard block")
	}
	checkAppsBlockLimits(t, "lite wildcard block", wild)
	if read := directiveSecs(t, wild, "proxy_read_timeout"); read < 900 {
		t.Errorf("lite proxy_read_timeout %ds is shorter than a quiet WebSocket needs", read)
	}
	if !regexp.MustCompile(`(?m)^\s*proxy_buffer_size\s+16k;`).MatchString(wild) ||
		!regexp.MustCompile(`(?m)^\s*proxy_buffers\s+8\s+16k;`).MatchString(wild) {
		t.Error("lite wildcard block: the upstream's response headers need proxy_buffer_size 16k and proxy_buffers 8 16k")
	}
}

// TestProductionAppsBlockCarriesTheEdgeLimits: the production application block
// holds the same limits, and its connection ceiling is its own: a browser that
// loads an application with many concurrent requests is not cut at the console's
// 100 per address, and the console's ceiling does not change.
func TestProductionAppsBlockCarriesTheEdgeLimits(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)
	var wild string
	for _, b := range serverBlocks(t, conf) {
		if strings.Contains(b, "listen 443 ssl") {
			wild = b
		}
	}
	if wild == "" {
		t.Fatal("the production template has no 443 application block")
	}
	checkAppsBlockLimits(t, "production application block", wild)
	if read := directiveSecs(t, wild, "proxy_read_timeout"); read < 900 {
		t.Errorf("production proxy_read_timeout %ds is shorter than a quiet WebSocket needs", read)
	}
	if !regexp.MustCompile(`(?m)^\s*proxy_buffer_size\s+16k;`).MatchString(wild) ||
		!regexp.MustCompile(`(?m)^\s*proxy_buffers\s+8\s+16k;`).MatchString(wild) {
		t.Error("production application block: the upstream's response headers need proxy_buffer_size 16k and proxy_buffers 8 16k")
	}
	if !regexp.MustCompile(`(?m)^\s*limit_conn\s+perip\s+500;`).MatchString(wild) {
		t.Error("production application block must set its own limit_conn perip 500: one page's concurrent requests share the console's ceiling otherwise")
	}
}

// TestConsoleEdgeLimitsAreUnchanged: the limits of the console's own blocks stay
// where they were. The application limits are per application block only.
func TestConsoleEdgeLimitsAreUnchanged(t *testing.T) {
	prod := readAppsFile(t, "nginx/nginx.conf")
	for _, want := range []string{
		"limit_conn perip 100;",
		"client_max_body_size 10m;",
		"client_header_buffer_size 1k;",
		"large_client_header_buffers 4 4k;",
	} {
		if !strings.Contains(prod, want) {
			t.Errorf("nginx.conf lost %q: the console's limit is not the application's to change", want)
		}
	}
	for _, path := range []string{"nginx/apps.conf.template", "nginx/apps.lite.conf.template"} {
		if strings.Contains(readAppsFile(t, path), "client_max_body_size 10m;") {
			t.Errorf("%s: an application block must not carry the console's body limit", path)
		}
	}
}

// The APISIX edge passes the same headers as the nginx edges. APISIX renders
// client_max_body_size itself (0, no limit, by default), so the snippet must
// not repeat it: nginx refuses to start on a duplicate directive.
func TestTheApisixEdgeReadsLargeApplicationHeaders(t *testing.T) {
	conf := readAppsFile(t, "../apisix-edge/config.yaml")
	m := regexp.MustCompile(`(?m)^    http_configuration_snippet: \|\n((?:      .*\n)+)`).FindStringSubmatch(conf)
	if m == nil {
		t.Fatal("nginx_config.http.http_configuration_snippet is not set")
	}
	if !regexp.MustCompile(`(?m)^\s*large_client_header_buffers\s+4\s+64k;`).MatchString(m[1]) {
		t.Errorf("the snippet does not set large_client_header_buffers 4 64k: %q", m[1])
	}
	if strings.Contains(m[1], "client_max_body_size") {
		t.Error("client_max_body_size in the snippet duplicates APISIX's own directive")
	}
}
