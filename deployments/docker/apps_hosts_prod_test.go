// ============================================================================
// OpenIDX Production edge: application hosts
// Tests for the *.<ACCESS_APPS_DOMAIN> server block that nginx-proxy serves
// next to the console's host. String checks in the style of nginx_test.go;
// the template is rendered and checked with nginx -t by hand, see the
// production README.
// ============================================================================

package docker

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

const (
	appsProdTemplatePath   = "nginx/apps.conf.template"
	appsProdEntrypointPath = "nginx/apps-entrypoint.prod.sh"
	prodComposePath        = "docker-compose.prod.yml"
)

// readAppsFile reads a file of the production edge and fails the test if it is
// missing.
func readAppsFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("Failed to read %s: %v", path, err)
	}
	return string(content)
}

// nginxSetHeaders returns, for each proxy_set_header in a template, its value
// as written (an empty string for `""`, which nginx reads as "do not send").
func nginxSetHeaders(conf string) map[string]string {
	re := regexp.MustCompile(`(?m)^\s*proxy_set_header\s+(\S+)\s+(.*);\s*$`)
	out := map[string]string{}
	for _, m := range re.FindAllStringSubmatch(conf, -1) {
		v := strings.TrimSpace(m[2])
		if v == `""` || v == `''` {
			v = ""
		}
		out[m[1]] = v
	}
	return out
}

// TestAppsTemplateIsOwnHTTPSBlock: the application hosts get a server block of
// their own, on the wildcard of the apps domain, with the operator's
// certificate from environment values. The console's block and the apps block
// are not the same block; apisix is not in the path.
func TestAppsTemplateIsOwnHTTPSBlock(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)

	allowed := []string{
		"listen 443 ssl http2;",
		"server_name *.${ACCESS_APPS_DOMAIN};",
		"ssl_certificate ${OPENIDX_APPS_TLS_CERT};",
		"ssl_certificate_key ${OPENIDX_APPS_TLS_KEY};",
		"proxy_pass http://access_service;",
	}
	for _, want := range allowed {
		if !strings.Contains(conf, want) {
			t.Errorf("apps template should contain %q", want)
		}
	}

	// Refused side: the application hosts do not go to APISIX, do not claim
	// the default server, and do not answer with their own page.
	refused := []string{
		"apisix_gateway",
		"listen 443 ssl http2 default_server",
		"return 200",
		"ssl_certificate /etc/letsencrypt",
	}
	for _, bad := range refused {
		if strings.Contains(conf, bad) {
			t.Errorf("apps template should not contain %q", bad)
		}
	}
}

// TestAppsTemplateOwnBodyLimitAndTimeouts: the apps block sets its own body
// limit (a 1 GB upload completes) and timeouts long enough for a 10 minute
// event stream and a 6 minute silent WebSocket, and it does not inherit the
// console's 10 MB limit.
func TestAppsTemplateOwnBodyLimitAndTimeouts(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)

	for _, want := range []string{
		"client_max_body_size 1g;",
		"proxy_read_timeout 900s;",
		"proxy_send_timeout 900s;",
		"send_timeout 900s;",
		"proxy_connect_timeout 60s;",
		"client_body_timeout 60s;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("apps template should contain %q", want)
		}
	}
	if strings.Contains(conf, "client_max_body_size 10M") {
		t.Error("apps block must not keep the console's 10 MB body limit")
	}
}

// TestAppsTemplateStreamsAreNotBuffered: event streams, long polls and
// WebSocket frames pass through without nginx holding them, and gzip does not
// hold a stream back either.
func TestAppsTemplateStreamsAreNotBuffered(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)

	for _, want := range []string{
		"proxy_buffering off;",
		"proxy_request_buffering off;",
		"gzip off;",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("apps template should contain %q", want)
		}
	}
	// Refused side: no block in the apps template turns buffering back on.
	if regexp.MustCompile(`(?m)^\s*proxy_buffering\s+on;`).MatchString(conf) {
		t.Error("apps template must not turn proxy_buffering on")
	}
}

// TestAppsTemplateWebSocketUpgrade: an upgrade request is forwarded with its
// Upgrade and Connection headers, through a map so that an ordinary request
// keeps the upstream keepalive.
func TestAppsTemplateWebSocketUpgrade(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)

	if !strings.Contains(conf, "map $http_upgrade $app_connection_upgrade") {
		t.Error("apps template should map $http_upgrade for the Connection header")
	}
	headers := nginxSetHeaders(conf)
	if headers["Upgrade"] != "$http_upgrade" {
		t.Errorf("Upgrade should be forwarded from $http_upgrade, got %q", headers["Upgrade"])
	}
	if headers["Connection"] != "$app_connection_upgrade" {
		t.Errorf("Connection should be the mapped value, got %q", headers["Connection"])
	}
	// Refused side: a plain Connection: upgrade on every request is what the
	// console block does; the apps block must not copy it.
	if headers["Connection"] == "upgrade" {
		t.Error("apps block must not send Connection: upgrade on every request")
	}
}

// TestAppsTemplateEdgeHeaders: the edge sets the forwarding headers itself and
// deletes what a client sent under the same names. The access service sees the
// real Host, and a client-sent organization header does not reach the decision.
func TestAppsTemplateEdgeHeaders(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)
	headers := nginxSetHeaders(conf)

	// Allowed side: values the edge computes.
	computed := map[string]string{
		"Host":               "$host",
		"X-Real-IP":          "$remote_addr",
		"X-Forwarded-For":    "$remote_addr",
		"X-Forwarded-Proto":  "$scheme",
		"X-Forwarded-Host":   "$host",
		"X-Forwarded-Port":   "$server_port",
		"X-Forwarded-Uri":    "$request_uri",
		"X-Forwarded-Method": "$request_method",
	}
	for name, want := range computed {
		if got, ok := headers[name]; !ok || got != want {
			t.Errorf("proxy_set_header %s should be %s, got %q (present=%v)", name, want, got, ok)
		}
	}

	// Refused side: client-sent copies of these names are deleted (empty value
	// means nginx does not send the header).
	deleted := []string{
		"X-Org-Slug",
		"X-Org-ID",
		"Forwarded",
		"X-Forwarded-Prefix",
	}
	for _, name := range deleted {
		if got, ok := headers[name]; !ok || got != "" {
			t.Errorf("client-sent %s must be deleted at the edge (proxy_set_header %s \"\"), got %q (present=%v)", name, name, got, ok)
		}
	}

	// Refused side: X-Forwarded-For is not appended to the client's own value.
	if strings.Contains(conf, "proxy_add_x_forwarded_for") {
		t.Error("apps block must not append to a client-sent X-Forwarded-For")
	}
}

// TestAppsHostsUnknownNameIsNotAnswered: a name outside the apps domain never
// reaches an application: the console's default server (server_name _ with
// return 444) still answers it, and the apps block does not claim it.
func TestAppsHostsUnknownNameIsNotAnswered(t *testing.T) {
	site := readAppsFile(t, "nginx/conf.d/openidx.tdv.org.conf")
	if !strings.Contains(site, "server_name _;") || !strings.Contains(site, "return 444;") {
		t.Error("the default server for unknown host names must stay: server_name _ with return 444")
	}

	conf := readAppsFile(t, appsProdTemplatePath)
	// Allowed side: on plain HTTP a name that matches no server is closed, not
	// redirected to the console. The console's port-80 server matches its own
	// host name by name, so it is unaffected. The 80 closing block is the only
	// block with server_name _.
	closing := regexp.MustCompile(`(?s)listen 80 default_server;\s*server_name _;\s*return 444;`)
	if !closing.MatchString(conf) {
		t.Error("apps template should close unknown names on port 80: listen 80 default_server; server_name _; return 444;")
	}
	if n := strings.Count(conf, "server_name _"); n != 1 {
		t.Errorf("only the port-80 closing block may use server_name _, found %d", n)
	}
	// Allowed side: the wildcard form is the name the apps blocks answer
	// (80 redirect, 443, and the closing block).
	if n := strings.Count(conf, "server_name "); n != 3 {
		t.Errorf("apps template should have three server blocks (80 redirect, 443, 80 closing), found %d server_name lines", n)
	}
	// Refused side: the 443 block is not the default server for unknown names.
	if strings.Contains(conf, "listen 443 ssl http2 default_server") {
		t.Error("the apps 443 block must not be the default server")
	}
}

// TestAppsPlainHTTPRedirectsOnlyAppsHosts: plain HTTP for an application host
// goes to HTTPS on that same host; nothing else is served there.
func TestAppsPlainHTTPRedirectsOnlyAppsHosts(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)

	if !regexp.MustCompile(`(?s)listen 80;\s*server_name \*\.\$\{ACCESS_APPS_DOMAIN\};.*?return 301 https://\$host\$request_uri;`).MatchString(conf) {
		t.Error("port 80 for application hosts should only redirect to https on the same host")
	}
}

// TestAppsEntrypointRendersOnlyWhenSet: the template is rendered only when the
// apps domain is set, so with it unset the edge serves what it served before.
// The values are checked against a strict pattern before they enter nginx
// config, because they are substituted into it.
func TestAppsEntrypointRendersOnlyWhenSet(t *testing.T) {
	script := readAppsFile(t, appsProdEntrypointPath)

	for _, want := range []string{
		`if [ -n "${ACCESS_APPS_DOMAIN:-}" ]; then`,
		`exec nginx -g 'daemon off;'`,
		`envsubst '${ACCESS_APPS_DOMAIN} ${OPENIDX_APPS_TLS_CERT} ${OPENIDX_APPS_TLS_KEY}'`,
		`/etc/openidx/apps.conf.template`,
		`/etc/nginx/openidx-apps/apps.conf`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("apps entrypoint should contain %q", want)
		}
	}
	// Refused side: a domain or path that could break out of the directive is
	// rejected before rendering.
	for _, want := range []string{
		`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`,
		`^/[A-Za-z0-9._/-]+$`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("apps entrypoint should validate values with %q", want)
		}
	}
}

// TestAppsNginxConfIncludesRenderedFile: the rendered file is included in the
// http block; a glob that matches nothing leaves the edge as before.
func TestAppsNginxConfIncludesRenderedFile(t *testing.T) {
	conf := readAppsFile(t, "nginx/nginx.conf")
	if !strings.Contains(conf, "include /etc/nginx/openidx-apps/*.conf;") {
		t.Error("nginx.conf should include the rendered apps configuration")
	}
	// The include must come after the upstreams the apps block uses.
	up := strings.Index(conf, "upstream access_service")
	inc := strings.Index(conf, "include /etc/nginx/openidx-apps/*.conf;")
	if up == -1 || inc == -1 || inc < up {
		t.Error("the apps include should follow the upstream definitions")
	}
}

// TestProdComposeAppsWiring: nginx-proxy runs the renderer, mounts the template
// and the operator's certificate directory read-only, and passes the apps
// domain to the access service unchanged. With the domain unset every value is
// empty, and the certificate directory is an empty mount.
func TestProdComposeAppsWiring(t *testing.T) {
	compose := readAppsFile(t, prodComposePath)

	start := strings.Index(compose, "\n  nginx-proxy:")
	end := strings.Index(compose, "\n  certbot:")
	if start == -1 || end == -1 || end <= start {
		t.Fatal("nginx-proxy service section not found")
	}
	section := compose[start:end]

	for _, want := range []string{
		"./nginx/apps-entrypoint.prod.sh:/etc/openidx/apps-entrypoint.prod.sh:ro",
		"./nginx/apps.conf.template:/etc/openidx/apps.conf.template:ro",
		"${OPENIDX_APPS_TLS_DIR:-./data/apps-tls}:/etc/openidx/apps-tls:ro",
		"ACCESS_APPS_DOMAIN: ${ACCESS_APPS_DOMAIN:-}",
		"OPENIDX_APPS_TLS_CERT: ${OPENIDX_APPS_TLS_CERT:-/etc/openidx/apps-tls/fullchain.pem}",
		"OPENIDX_APPS_TLS_KEY: ${OPENIDX_APPS_TLS_KEY:-/etc/openidx/apps-tls/privkey.pem}",
		"/bin/sh /etc/openidx/apps-entrypoint.prod.sh",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("nginx-proxy should contain %q", want)
		}
	}
	// Refused side: the nginx-proxy still reads the console's certificate
	// tree read-only and does not get the operator's key directory writable.
	if strings.Contains(section, "apps-tls:/etc/openidx/apps-tls:rw") {
		t.Error("the operator's certificate directory must be mounted read-only")
	}

	// The access service gets the same apps domain value (it decides on the
	// bare-label form of publish requests); unset, it stays empty.
	accLoc := regexp.MustCompile(`(?m)^  access-service:\s*$`).FindStringIndex(compose)
	if accLoc == nil {
		t.Fatal("access-service section not found")
	}
	accSection := compose[accLoc[0]:]
	if next := regexp.MustCompile(`(?m)^  [a-z][a-z0-9-]*:\s*$`).FindStringIndex(accSection[accLoc[1]-accLoc[0]:]); next != nil {
		accSection = accSection[:accLoc[1]-accLoc[0]+next[0]]
	}
	if !strings.Contains(accSection, "- ACCESS_APPS_DOMAIN=${ACCESS_APPS_DOMAIN:-}") {
		t.Error("access-service should receive ACCESS_APPS_DOMAIN, empty when unset")
	}
}

// composeServiceSection returns the text of one service of a compose file, from
// its key to the next service key at the same indent.
func composeServiceSection(t *testing.T, compose, name string) string {
	t.Helper()
	start := strings.Index(compose, "\n  "+name+":")
	if start == -1 {
		t.Fatalf("service %s not found", name)
	}
	rest := compose[start+1:]
	if next := regexp.MustCompile(`(?m)^  [a-z][a-z0-9-]*:[ \t]*$`).FindStringIndex(rest[1:]); next != nil {
		return rest[:next[0]+1]
	}
	return rest
}

// appsReadmeSection returns the Application Hosts section of the production guide.
func appsReadmeSection(t *testing.T) string {
	t.Helper()
	readme := readAppsFile(t, "README.PRODUCTION.md")
	start := strings.Index(readme, "\n## Application Hosts\n")
	end := strings.Index(readme, "\n## Service Access\n")
	if start == -1 || end == -1 || end <= start {
		t.Fatal("Application Hosts section not found in README.PRODUCTION.md")
	}
	return readme[start:end]
}

// TestAppsTemplateOwnResponseHeaders: an application's response does not get the
// console's headers. The apps 443 block sets its own add_header at server level,
// which replaces the http-level set in nginx.conf, and adds only the transport
// header. The headers an application sends, such as Referrer-Policy and
// X-Frame-Options, reach the client unchanged.
func TestAppsTemplateOwnResponseHeaders(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)

	// Allowed side: the server-level add_header (four spaces, not a location's).
	if !regexp.MustCompile(`(?m)^    add_header Strict-Transport-Security "[^"]+" always;$`).MatchString(conf) {
		t.Error("the apps block should set its own Strict-Transport-Security at server level")
	}
	// Refused side: the console's policy is not added to application responses.
	for _, bad := range []string{
		"add_header X-Frame-Options",
		"add_header Referrer-Policy",
		"add_header X-Content-Type-Options",
		"add_header X-XSS-Protection",
		"add_header Content-Security-Policy",
	} {
		if strings.Contains(conf, bad) {
			t.Errorf("apps template must not add %q: the application's own header must reach the client", bad)
		}
	}
}

// TestAppsTemplateRefusesOperationalPaths: access-service's metrics, health and
// management routes are not an application's. On an application host they
// answer 404 at the edge, and every other path still goes to access-service.
func TestAppsTemplateRefusesOperationalPaths(t *testing.T) {
	conf := readAppsFile(t, appsProdTemplatePath)

	// Allowed side: the rest of the host goes to access-service as before.
	if !regexp.MustCompile(`(?m)^    location / \{`).MatchString(conf) {
		t.Error("apps block should keep location / to access-service")
	}
	// Refused side: each route is answered 404 by its own location.
	for _, loc := range []string{
		"= /metrics",
		"^~ /health",
		"^~ /access/health",
		"^~ /access/ready",
		"^~ /api/v1/access/",
	} {
		re := regexp.MustCompile(`(?m)^\s*location ` + regexp.QuoteMeta(loc) + `\s*\{\s*return 404;\s*\}`)
		if !re.MatchString(conf) {
			t.Errorf("apps block should refuse %q with return 404 in its own location", loc)
		}
	}
}

// TestProdComposeNginxProxySharesNetworkWithUpstreams: nginx resolves its
// upstreams when it starts. Those services are on openidx-network (in
// docker-compose.yml), so nginx-proxy must join that network too; on the default
// network alone it cannot resolve them.
func TestProdComposeNginxProxySharesNetworkWithUpstreams(t *testing.T) {
	compose := readAppsFile(t, prodComposePath)
	base := readAppsFile(t, "docker-compose.yml")

	for _, svc := range []string{"access-service", "admin-console", "apisix", "oauth-service"} {
		if !strings.Contains(composeServiceSection(t, base, svc), "openidx-network") {
			t.Errorf("%s should be on openidx-network in docker-compose.yml", svc)
		}
	}
	proxy := composeServiceSection(t, compose, "nginx-proxy")
	joined := regexp.MustCompile(`(?m)^    networks: \[[^\]\n]*\bopenidx-network\b[^\]\n]*\]\s*$`).MatchString(proxy) ||
		regexp.MustCompile(`(?m)^    networks:\s*\n(\s+- \S+\s*\n)*\s+- openidx-network\s*$`).MatchString(proxy)
	if !joined {
		t.Error("nginx-proxy should join openidx-network, the network its upstreams are on")
	}
}

// TestAppsDocsNameTheComposeEnvFile: Compose reads .env for interpolation, and
// the guide's commands pass no --env-file, so the application-host values go in
// .env. Naming .env.local there would leave the domain empty without an error.
func TestAppsDocsNameTheComposeEnvFile(t *testing.T) {
	section := appsReadmeSection(t)
	if strings.Contains(section, "`.env.local`") {
		t.Error("the Application Hosts section must not name .env.local: Compose does not read it without --env-file")
	}
	if !strings.Contains(section, "`.env`") {
		t.Error("the Application Hosts section should name .env, the file Compose reads")
	}
}

// TestAppsDocsTrustedProxies: access-service takes the client address from
// X-Forwarded-For only from a hop it trusts. The guide and the upgrade note tell
// the operator to name the edge's address in OIDX_TRUSTED_PROXIES.
func TestAppsDocsTrustedProxies(t *testing.T) {
	if !strings.Contains(appsReadmeSection(t), "OIDX_TRUSTED_PROXIES") {
		t.Error("README Application Hosts should tell the operator to set OIDX_TRUSTED_PROXIES")
	}
	if !strings.Contains(readAppsFile(t, "../../changelog.d/app-hosts-production-edge.md"), "OIDX_TRUSTED_PROXIES") {
		t.Error("the changelog upgrade note should mention OIDX_TRUSTED_PROXIES")
	}
}

// TestAppsDocsPlainHTTPUnknownNameClosed: the guide says what happens to an
// unknown name on both ports: it is closed with 444, not redirected.
func TestAppsDocsPlainHTTPUnknownNameClosed(t *testing.T) {
	section := appsReadmeSection(t)
	if !strings.Contains(section, "port 80") || !strings.Contains(section, "444") {
		t.Error("README Application Hosts should say that unknown names are closed with 444 on port 80 as on 443")
	}
	if strings.Contains(section, "the console's default server closes") {
		t.Error("README should not say only the console's default server closes unknown names")
	}
}
