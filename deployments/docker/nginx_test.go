// ============================================================================
// OpenIDX Production nginx Configuration Tests
// Tests for nginx configuration validation
// ============================================================================

package docker

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestNginxMainConfiguration validates main nginx.conf structure
func TestNginxMainConfiguration(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate user directive
	if !strings.Contains(contentStr, "user nginx;") {
		t.Error("Should run as nginx user")
	}

	// Validate worker processes
	if !strings.Contains(contentStr, "worker_processes auto;") {
		t.Error("Should use auto worker processes")
	}

	// Validate events section
	if !strings.Contains(contentStr, "events {") {
		t.Error("Missing events section")
	}

	// Validate worker connections
	if !strings.Contains(contentStr, "worker_connections 4096;") {
		t.Error("Should configure 4096 worker connections")
	}

	// Validate http section
	if !strings.Contains(contentStr, "http {") {
		t.Error("Missing http section")
	}
}

// TestNginxPerformanceSettings validates performance optimization
func TestNginxPerformanceSettings(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate sendfile
	if !strings.Contains(contentStr, "sendfile on;") {
		t.Error("sendfile should be enabled")
	}

	// Validate tcp_nopush
	if !strings.Contains(contentStr, "tcp_nopush on;") {
		t.Error("tcp_nopush should be enabled")
	}

	// Validate tcp_nodelay
	if !strings.Contains(contentStr, "tcp_nodelay on;") {
		t.Error("tcp_nodelay should be enabled")
	}

	// Validate keepalive
	if !strings.Contains(contentStr, "keepalive_timeout") {
		t.Error("Should configure keepalive_timeout")
	}

	// Validate server tokens off
	if !strings.Contains(contentStr, "server_tokens off;") {
		t.Error("server_tokens should be disabled")
	}
}

// TestNginxGzipConfiguration validates gzip compression
func TestNginxGzipConfiguration(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate gzip enabled
	if !strings.Contains(contentStr, "gzip on;") {
		t.Error("gzip should be enabled")
	}

	// Validate gzip_vary
	if !strings.Contains(contentStr, "gzip_vary on;") {
		t.Error("gzip_vary should be enabled")
	}

	// Validate gzip_proxied
	if !strings.Contains(contentStr, "gzip_proxied any;") {
		t.Error("gzip_proxied should be set to any")
	}

	// Validate gzip_comp_level
	if !strings.Contains(contentStr, "gzip_comp_level 6;") {
		t.Error("gzip_comp_level should be 6")
	}

	// Validate gzip_types includes common formats
	requiredTypes := []string{
		"text/plain",
		"text/css",
		"application/json",
		"application/javascript",
	}

	for _, contentType := range requiredTypes {
		if !strings.Contains(contentStr, contentType) {
			t.Errorf("gzip_types should include: %s", contentType)
		}
	}
}

// TestNginxSecurityHeaders validates security headers
func TestNginxSecurityHeaders(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate security headers are added
	requiredHeaders := []string{
		"X-Frame-Options",
		"X-Content-Type-Options",
		"X-XSS-Protection",
		"Referrer-Policy",
		"Strict-Transport-Security",
	}

	for _, header := range requiredHeaders {
		if !strings.Contains(contentStr, "add_header "+header) && !strings.Contains(contentStr, "add_header "+header+" ") {
			t.Errorf("Missing security header: %s", header)
		}
	}

	// Validate HSTS configuration
	if !strings.Contains(contentStr, "max-age=31536000") {
		t.Error("HSTS should have 1 year max-age")
	}

	if !strings.Contains(contentStr, "includeSubDomains") {
		t.Error("HSTS should include subdomains")
	}
}

// TestNginxBuffersConfiguration validates buffer settings
func TestNginxBuffersConfiguration(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate buffer size directives
	bufferDirectives := []string{
		"client_body_buffer_size",
		"client_max_body_size",
		"client_header_buffer_size",
		"large_client_header_buffers",
	}

	for _, directive := range bufferDirectives {
		if !strings.Contains(contentStr, directive) {
			t.Errorf("Missing buffer directive: %s", directive)
		}
	}

	// Validate max body size allows uploads
	if !strings.Contains(contentStr, "client_max_body_size 10m") {
		t.Error("Should allow 10M body size")
	}
}

// TestNginxSSLSessionCache validates SSL session cache
func TestNginxSSLSessionCache(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate SSL session cache
	if !strings.Contains(contentStr, "ssl_session_cache shared:SSL:10m;") {
		t.Error("Should configure SSL session cache")
	}

	// Validate SSL session timeout
	if !strings.Contains(contentStr, "ssl_session_timeout 10m;") {
		t.Error("Should configure SSL session timeout")
	}
}

// TestNginxSiteSSLProtocols validates TLS protocol configuration
func TestNginxSiteSSLProtocols(t *testing.T) {
	confPath := "nginx/site.conf.template"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read site config: %v", err)
	}

	contentStr := string(content)

	// Validate TLS 1.2 and 1.3 only
	if !strings.Contains(contentStr, "ssl_protocols TLSv1.2 TLSv1.3;") {
		t.Error("Should only allow TLS 1.2 and 1.3")
	}

	// Validate strong ciphers
	if !strings.Contains(contentStr, "ssl_ciphers") {
		t.Error("Should configure SSL ciphers")
	}

	// Validate prefer server ciphers
	if !strings.Contains(contentStr, "ssl_prefer_server_ciphers off;") {
		t.Error("Should prefer server ciphers off (let client choose)")
	}
}

// TestNginxSiteACMEChallenge validates ACME challenge location
func TestNginxSiteACMEChallenge(t *testing.T) {
	confPath := "nginx/site.conf.template"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read site config: %v", err)
	}

	contentStr := string(content)

	// Validate ACME challenge location
	if !strings.Contains(contentStr, "/.well-known/acme-challenge/") {
		t.Error("Should configure ACME challenge location")
	}

	// Validate webroot path
	if !strings.Contains(contentStr, "root /var/www/certbot;") {
		t.Error("Should use certbot webroot for ACME challenges")
	}

	// Validate try_files
	if !strings.Contains(contentStr, "try_files $uri =404;") {
		t.Error("Should use try_files for ACME challenges")
	}
}

// TestNginxSiteClientBodySize validates client body size limit
func TestNginxSiteClientBodySize(t *testing.T) {
	confPath := "nginx/site.conf.template"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read site config: %v", err)
	}

	contentStr := string(content)

	// Validate client_max_body_size
	if !strings.Contains(contentStr, "client_max_body_size 10M;") {
		t.Error("Should allow 10M client body size")
	}
}

// TestNginxSiteAccessLogs validates access log configuration
func TestNginxSiteAccessLogs(t *testing.T) {
	confPath := "nginx/site.conf.template"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read site config: %v", err)
	}

	contentStr := string(content)

	// Validate access log
	if !strings.Contains(contentStr, "access_log /var/log/nginx/openidx-access.log main;") {
		t.Error("Should configure access log")
	}

	// Validate error log
	if !strings.Contains(contentStr, "error_log /var/log/nginx/openidx-error.log;") {
		t.Error("Should configure error log")
	}
}

// TestNginxSiteDefaultServer validates default server block
func TestNginxSiteDefaultServer(t *testing.T) {
	confPath := "nginx/site.conf.template"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read site config: %v", err)
	}

	contentStr := string(content)

	// Validate default server for invalid hostnames
	if !strings.Contains(contentStr, "server_name _;") {
		t.Error("Should have default server for invalid hostnames")
	}

	// Validate default_server directive
	if !strings.Contains(contentStr, "default_server") {
		t.Error("Should mark server as default")
	}

	// Validate returns 444 for invalid hostnames
	if !strings.Contains(contentStr, "return 444;") {
		t.Error("Should return 444 for invalid hostnames")
	}
}

// TestNginxConfigSyntax validates config file syntax
func TestNginxConfigSyntax(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Check for balanced braces
	openBraces := strings.Count(contentStr, "{")
	closeBraces := strings.Count(contentStr, "}")

	if openBraces != closeBraces {
		t.Errorf("Unbalanced braces: %d open, %d close", openBraces, closeBraces)
	}

	// Count potential missing semicolons (lines that should have them but don't)
	lines := strings.Split(contentStr, "\n")
	missingSemicolon := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Skip comments, empty lines, and blocks
		if strings.HasPrefix(line, "#") || line == "" ||
			strings.HasSuffix(line, "{") || strings.HasSuffix(line, "}") {
			continue
		}
		// Check if line looks like a directive without semicolon
		if regexp.MustCompile(`^[a-z_]+`).MatchString(line) &&
			!strings.Contains(line, ";") &&
			!strings.Contains(line, "#") {
			missingSemicolon++
		}
	}

	if missingSemicolon > 5 {
		t.Errorf("Too many directives possibly missing semicolons: %d", missingSemicolon)
	}
}

// TestNginxMimeTypes validates MIME types configuration
func TestNginxMimeTypes(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate mime.types include
	if !strings.Contains(contentStr, "include /etc/nginx/mime.types;") {
		t.Error("Should include mime.types")
	}

	// Validate default type
	if !strings.Contains(contentStr, "default_type application/octet-stream;") {
		t.Error("Should set default MIME type")
	}
}

// TestNginxLoggingFormat validates log format
func TestNginxLoggingFormat(t *testing.T) {
	confPath := "nginx/nginx.conf"

	content, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}

	contentStr := string(content)

	// Validate log_format definition
	if !strings.Contains(contentStr, "log_format main") {
		t.Error("Should define main log format")
	}

	// Validate log format includes common variables
	requiredVars := []string{
		"$remote_addr",
		"$request",
		"$status",
		"$body_bytes_sent",
		"$request_time",
	}

	for _, logVar := range requiredVars {
		if !strings.Contains(contentStr, logVar) {
			t.Errorf("Log format should include: %s", logVar)
		}
	}
}

// TestNginxSlowRequestHardening pins the slowloris / slow-body / connection-flood
// floor at the compose edge (global-scale plan task 0.3). nginx's defaults hold
// a half-sent request for a minute; a flood does not need bandwidth, only a
// server willing to wait.
func TestNginxSlowRequestHardening(t *testing.T) {
	content, err := os.ReadFile("nginx/nginx.conf")
	if err != nil {
		t.Fatalf("Failed to read nginx.conf: %v", err)
	}
	conf := string(content)

	for _, want := range []string{
		"client_header_timeout 10s;",
		"client_body_timeout 10s;",
		"send_timeout 30s;",
		"reset_timedout_connection on;",
		"limit_conn_zone $binary_remote_addr zone=perip:10m;",
		"limit_conn perip 100;",
		"limit_conn_status 429;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("nginx.conf must carry %q (slow-request / connection-flood floor)", want)
		}
	}

	// The realip block is guidance, not active: with nothing in front of this
	// nginx the TCP peer IS the client, and trusting a header here would let
	// any caller pick its own limit_conn key.
	for _, line := range strings.Split(conf, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "set_real_ip_from") || strings.HasPrefix(trimmed, "real_ip_header") {
			t.Errorf("realip must stay commented until an edge provider is in front: %q", trimmed)
		}
	}
}

// TestNginxEdgeCacheZoneIsReal pins global-scale plan task 1.3. The site config
// carried proxy_cache_valid on the discovery and JWKS locations with no cache
// zone anywhere — and proxy_cache_valid without proxy_cache is a comment, so
// every discovery and JWKS request reached the oauth-service. A JWKS flood is
// the cheapest way to make the edge hammer the ISSUE plane.
func TestNginxEdgeCacheZoneIsReal(t *testing.T) {
	main, err := os.ReadFile("nginx/nginx.conf")
	if err != nil {
		t.Fatalf("read nginx.conf: %v", err)
	}
	site, err := os.ReadFile("nginx/site.conf.template")
	if err != nil {
		t.Fatalf("read site conf: %v", err)
	}
	if !strings.Contains(string(main), "proxy_cache_path") || !strings.Contains(string(main), "keys_zone=openidx_edge:") {
		t.Fatal("nginx.conf must define the openidx_edge cache zone; proxy_cache_valid without a zone caches nothing")
	}
	for _, loc := range []string{"location = /.well-known/jwks.json", "location = /.well-known/openid-configuration"} {
		i := strings.Index(string(site), loc)
		if i == -1 {
			t.Fatalf("%s missing", loc)
		}
		block := string(site)[i : i+strings.Index(string(site)[i:], "\n    }")]
		for _, want := range []string{"proxy_cache openidx_edge;", "proxy_cache_valid 200", "proxy_cache_lock on;", "proxy_cache_use_stale"} {
			if !strings.Contains(block, want) {
				t.Errorf("%s must carry %q", loc, want)
			}
		}
	}
}

// TestSPAEntryDocumentIsNeverCached pins the other half of task 1.3 across the
// nginx configs that serve the console: hashed assets immutable for a year,
// index.html no-cache, and — because add_header does not merge — the security
// headers repeated inside the index.html location.
func TestSPAEntryDocumentIsNeverCached(t *testing.T) {
	for _, f := range []string{"nginx/admin-console.conf", "nginx/admin-console.lite.conf", "oidx-nginx/nginx.conf", "../../web/admin-console/nginx.conf"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		conf := string(raw)
		if !strings.Contains(conf, `add_header Cache-Control "public, immutable"`) || !strings.Contains(conf, "expires 1y;") {
			t.Errorf("%s: hashed assets must be immutable for a year", f)
		}
		i := strings.Index(conf, "location = /index.html")
		if i == -1 {
			t.Errorf("%s: index.html must have its own location with Cache-Control no-cache", f)
			continue
		}
		block := conf[i : i+strings.Index(conf[i:], "\n    }")+1]
		if !strings.Contains(block, `Cache-Control "no-cache"`) {
			t.Errorf("%s: index.html must be no-cache", f)
		}
		for _, h := range []string{"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"} {
			if !strings.Contains(block, h) {
				t.Errorf("%s: index.html location must repeat %s (add_header does not merge)", f, h)
			}
		}
	}
}
