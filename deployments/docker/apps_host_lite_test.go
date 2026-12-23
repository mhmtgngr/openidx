// ============================================================================
// Application hosts in the lite install (design section "Dilimler", slice 4a).
//
// The lite install's console nginx answers the console's own names. When the
// deployment sets OPENIDX_APPS_DOMAIN it also answers *.<that domain> on a
// second port, with the operator's certificate, and passes every request to
// access-service with the original Host. These tests read the template, the
// hook that renders it, and the compose file that wires them, and, when nginx
// is installed, run `nginx -t` on the rendered configuration.
// ============================================================================

package docker

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const (
	appsTemplatePath = "nginx/apps.lite.conf.template"
	appsHookPath     = "nginx/apps-entrypoint.sh"
	liteComposePath  = "docker-compose.lite.yml"
)

// appsWildcardBlock is the server block that answers the application names:
// the one whose server_name is the wildcard. It is cut out of the template so
// the checks below cannot be satisfied by the console's block or by a comment.
func appsWildcardBlock(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(appsTemplatePath)
	if err != nil {
		t.Fatalf("read %s: %v", appsTemplatePath, err)
	}
	for _, block := range splitServerBlocks(string(body)) {
		if strings.Contains(block, "server_name *.@APPS_DOMAIN@;") {
			return block
		}
	}
	t.Fatalf("%s has no server block whose server_name is *.@APPS_DOMAIN@", appsTemplatePath)
	return ""
}

// appsCatchAllBlock is the server block that answers every other name.
func appsCatchAllBlock(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(appsTemplatePath)
	if err != nil {
		t.Fatalf("read %s: %v", appsTemplatePath, err)
	}
	for _, block := range splitServerBlocks(string(body)) {
		if strings.Contains(block, "server_name _;") {
			return block
		}
	}
	t.Fatalf("%s has no catch-all server block (server_name _;)", appsTemplatePath)
	return ""
}

// splitServerBlocks returns the text of each top-level `server { ... }` block.
// The template keeps braces out of its comments, so brace depth is enough.
func splitServerBlocks(src string) []string {
	var blocks []string
	for {
		start := strings.Index(src, "server {")
		if start < 0 {
			return blocks
		}
		depth := 0
		end := -1
		for i := start; i < len(src); i++ {
			switch src[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = i + 1
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return blocks
		}
		blocks = append(blocks, src[start:end])
		src = src[end:]
	}
}

// Slice 4a: the application server block does not inherit the console block's
// headers, compression or 10 MB body limit, and it has a limit of its own.
func TestAppsHostLiteBlockDoesNotInheritTheConsoleBlock(t *testing.T) {
	block := appsWildcardBlock(t)

	for _, forbidden := range []string{"add_header", "gzip", "client_max_body_size 10m", "Content-Security-Policy"} {
		if strings.Contains(block, forbidden) {
			t.Errorf("the application block must not carry %q; it is a separate block from the console's", forbidden)
		}
	}
	if !regexp.MustCompile(`client_max_body_size\s+1g;`).MatchString(block) {
		t.Error("the application block needs its own body limit (client_max_body_size 1g, the design's upload acceptance)")
	}
}

// Slice 4a item 2: the edge deletes what the client sent in these headers and
// sets its own. An empty proxy_set_header value removes the header in nginx.
func TestAppsHostLiteEdgeDropsClientSentForwardingHeaders(t *testing.T) {
	block := appsWildcardBlock(t)

	// Headers the edge does not send itself are deleted outright. The
	// forwarding headers it does send (X-Forwarded-For, -Proto, -Host and
	// X-Real-IP) replace the client's copy, because proxy_set_header overwrites
	// rather than appends; the check for those is the set list below.
	for _, name := range []string{"X-Org-Slug", "Forwarded"} {
		want := "proxy_set_header " + name + ` "";`
		if !strings.Contains(block, want) {
			t.Errorf("the application block must delete a client-sent %s with %q", name, want)
		}
	}

	own := map[string]string{
		"X-Real-IP":         "proxy_set_header X-Real-IP $remote_addr;",
		"X-Forwarded-For":   "proxy_set_header X-Forwarded-For $remote_addr;",
		"X-Forwarded-Proto": "proxy_set_header X-Forwarded-Proto $scheme;",
		"X-Forwarded-Host":  "proxy_set_header X-Forwarded-Host $http_host;",
		"Host":              "proxy_set_header Host $http_host;",
	}
	for name, want := range own {
		if !strings.Contains(block, want) {
			t.Errorf("the application block must set its own %s: %q", name, want)
		}
	}
}

// Slice 4a item 3: a host name no application owns gets no application answer.
// 444 closes the connection without a response; it is the catch-all, the only
// block that is the default server, and it proxies nothing.
func TestAppsHostLiteUnknownHostGetsNoAnswer(t *testing.T) {
	catchAll := appsCatchAllBlock(t)

	if !strings.Contains(catchAll, "listen 8443 ssl default_server;") {
		t.Error("the catch-all must be the default server of the application port, so an unknown Host lands on it")
	}
	if !strings.Contains(catchAll, "return 444;") {
		t.Error("the catch-all must close the connection (return 444)")
	}
	if strings.Contains(catchAll, "proxy_pass") {
		t.Error("the catch-all must not proxy anything")
	}

	wildcard := appsWildcardBlock(t)
	if strings.Contains(wildcard, "default_server") {
		t.Error("only the catch-all may be the default server; the wildcard block must not be")
	}
	if !strings.Contains(wildcard, "listen 8443 ssl;") {
		t.Error("the wildcard block must listen on the application port with TLS")
	}
}

// Slice 4a: the block passes everything to access-service with the original
// Host, supports the WebSocket upgrade and long-lived event streams.
func TestAppsHostLiteProxiesToAccessWithStreamingAndUpgrade(t *testing.T) {
	block := appsWildcardBlock(t)

	for _, want := range []string{
		"set $upstream http://access-service:8007;",
		"proxy_pass $upstream;",
		"proxy_http_version 1.1;",
		"proxy_set_header Upgrade $http_upgrade;",
		"proxy_set_header Connection $apps_connection_upgrade;",
		"proxy_buffering off;",
		"proxy_request_buffering off;",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the application block is missing %q", want)
		}
	}

	read := regexp.MustCompile(`proxy_read_timeout\s+(\d+)s;`).FindStringSubmatch(block)
	if read == nil {
		t.Fatal("the application block sets no proxy_read_timeout")
	}
	if secs, err := strconv.Atoi(read[1]); err != nil || secs < 300 {
		t.Errorf("proxy_read_timeout %ss is too short for an event stream or a quiet WebSocket", read[1])
	}

	template, err := os.ReadFile(appsTemplatePath)
	if err != nil {
		t.Fatalf("read %s: %v", appsTemplatePath, err)
	}
	if !strings.Contains(string(template), "map $http_upgrade $apps_connection_upgrade {") {
		t.Error("the template must define its own $apps_connection_upgrade map (the console's map is in another block)")
	}
}

// The certificate is the operator's: the hook renders the template with the
// certificate directory, and the template never names a certificate authority.
func TestAppsHostLiteTerminatesTLSWithTheOperatorCertificate(t *testing.T) {
	block := appsWildcardBlock(t)
	for _, want := range []string{
		"ssl_certificate     @APPS_CERT_DIR@/fullchain.pem;",
		"ssl_certificate_key @APPS_CERT_DIR@/privkey.pem;",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the application block must read the operator's certificate: %q", want)
		}
	}
	body, _ := os.ReadFile(appsTemplatePath)
	for _, forbidden := range []string{"acme", "certbot", "letsencrypt"} {
		if strings.Contains(strings.ToLower(string(body)), forbidden) {
			t.Errorf("the template must not depend on an ACME client (%q found)", forbidden)
		}
	}
}

// The hook renders the template only when the apps domain is set, and refuses
// a value that is not a plain host name or a missing certificate. With the
// domain unset it writes nothing, so the install behaves as before.
func TestAppsHostLiteHookRendersOnlyWhenTheDomainIsSet(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this machine")
	}
	info, err := os.Stat(appsHookPath)
	if err != nil {
		t.Fatalf("read %s: %v", appsHookPath, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Errorf("%s must be executable: the image runs /docker-entrypoint.d/*.sh only when it is", appsHookPath)
	}

	dir := t.TempDir()
	certDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"fullchain.pem", "privkey.pem"} {
		if err := os.WriteFile(filepath.Join(certDir, f), []byte("placeholder\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	run := func(domain string) (string, string, error) {
		out := filepath.Join(dir, "conf.d", "apps.conf")
		_ = os.Remove(out)
		_ = os.MkdirAll(filepath.Dir(out), 0o755)
		cmd := exec.Command("sh", appsHookPath)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"OPENIDX_APPS_DOMAIN=" + domain,
			"OPENIDX_APPS_TEMPLATE=" + appsTemplatePath,
			"OPENIDX_APPS_OUTPUT=" + out,
			"OPENIDX_APPS_CERT_DIR=" + certDir,
		}
		msg, err := cmd.CombinedOutput()
		return out, string(msg), err
	}

	// Unset: nothing is written and the hook succeeds.
	out, msg, err := run("")
	if err != nil {
		t.Fatalf("unset domain: the hook must succeed, got %v: %s", err, msg)
	}
	if _, statErr := os.Stat(out); statErr == nil {
		t.Error("unset domain: the hook wrote a configuration; the install must behave as before")
	}

	// Set: the rendered file names the wildcard and carries no placeholder.
	out, msg, err = run("apps.example.test")
	if err != nil {
		t.Fatalf("set domain: the hook failed: %v: %s", err, msg)
	}
	rendered, readErr := os.ReadFile(out)
	if readErr != nil {
		t.Fatalf("set domain: no configuration rendered: %v", readErr)
	}
	text := string(rendered)
	if !strings.Contains(text, "server_name *.apps.example.test;") {
		t.Error("the rendered wildcard does not name the apps domain")
	}
	if strings.Contains(text, "@") {
		t.Error("a placeholder survived rendering")
	}
	if !strings.Contains(text, certDir+"/fullchain.pem") {
		t.Error("the rendered certificate path is not the operator's directory")
	}

	// Refused: a value that is not a plain host name, and a missing certificate.
	for _, bad := range []string{"Apps_Example.test", "apps..example.test", ".apps.example.test", "nodots", "apps.example.test;"} {
		if _, msg, err := run(bad); err == nil {
			t.Errorf("domain %q was accepted: %s", bad, msg)
		}
	}
	if err := os.Remove(filepath.Join(certDir, "privkey.pem")); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := run("apps.example.test"); err == nil {
		t.Errorf("a missing private key was accepted: %s", msg)
	}
}

// When nginx is installed, the rendered configuration passes `nginx -t`.
func TestAppsHostLiteRenderedConfigPassesNginxTest(t *testing.T) {
	nginxBin, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed here; the rendered-configuration check runs where it is")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed here")
	}

	dir := t.TempDir()
	certDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gen := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
		"-nodes", "-days", "1", "-subj", "/CN=*.apps.example.test",
		"-keyout", filepath.Join(certDir, "privkey.pem"), "-out", filepath.Join(certDir, "fullchain.pem"))
	if msg, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v: %s", err, msg)
	}

	apps := filepath.Join(dir, "conf", "apps.conf")
	if err := os.MkdirAll(filepath.Dir(apps), 0o755); err != nil {
		t.Fatal(err)
	}
	render := exec.Command("sh", appsHookPath)
	render.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"OPENIDX_APPS_DOMAIN=apps.example.test",
		"OPENIDX_APPS_TEMPLATE=" + appsTemplatePath,
		"OPENIDX_APPS_OUTPUT=" + apps,
		"OPENIDX_APPS_CERT_DIR=" + certDir,
	}
	if msg, err := render.CombinedOutput(); err != nil {
		t.Fatalf("render: %v: %s", err, msg)
	}

	pid := filepath.Join(dir, "nginx.pid")
	conf := filepath.Join(dir, "nginx.conf")
	main := "pid " + pid + ";\nevents {}\nhttp {\n" +
		"  access_log off;\n" +
		"  client_body_temp_path " + dir + "/body;\n" +
		"  proxy_temp_path " + dir + "/proxy;\n" +
		"  include " + apps + ";\n" +
		"}\n"
	if err := os.WriteFile(conf, []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"body", "proxy", "logs"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	test := exec.Command(nginxBin, "-t", "-p", dir, "-c", conf)
	if msg, err := test.CombinedOutput(); err != nil {
		t.Fatalf("nginx -t on the rendered application configuration: %v: %s", err, msg)
	}
}

// The compose file wires the template, the hook, the certificate and the port,
// and passes the apps domain to the console's container. The port is bound to
// 127.0.0.1 unless the operator says otherwise.
func TestAppsHostLiteComposeWiresTheEdge(t *testing.T) {
	body, err := os.ReadFile(liteComposePath)
	if err != nil {
		t.Fatalf("read %s: %v", liteComposePath, err)
	}
	text := string(body)

	loc := regexp.MustCompile(`(?m)^  admin-console:\n`).FindStringIndex(text)
	if loc == nil {
		t.Fatal("the lite compose file has no admin-console service")
	}
	service := text[loc[0]:]
	if next := regexp.MustCompile(`(?m)^  [a-z-]+:\n`).FindStringIndex(service[loc[1]-loc[0]:]); next != nil {
		service = service[:loc[1]-loc[0]+next[0]]
	}

	for _, want := range []string{
		"OPENIDX_APPS_DOMAIN=${OPENIDX_APPS_DOMAIN:-}",
		"./nginx/apps-entrypoint.sh:/docker-entrypoint.d/40-openidx-apps.sh:ro",
		"./nginx/apps.lite.conf.template:/etc/openidx/apps.conf.template:ro",
		"${OPENIDX_APPS_TLS_CERT:-/dev/null}:/etc/openidx/apps-tls/fullchain.pem:ro",
		"${OPENIDX_APPS_TLS_KEY:-/dev/null}:/etc/openidx/apps-tls/privkey.pem:ro",
		"${OPENIDX_APPS_BIND:-127.0.0.1}:${OPENIDX_APPS_PORT:-8443}:8443",
	} {
		if !strings.Contains(service, want) {
			t.Errorf("admin-console is missing %q", want)
		}
	}

	// The console's own port is unchanged.
	if !strings.Contains(service, `"${OPENIDX_CONSOLE_BIND:-0.0.0.0}:${OPENIDX_CONSOLE_PORT:-3000}:8080"`) {
		t.Error("the console's published port changed")
	}
}
