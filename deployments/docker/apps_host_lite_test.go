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
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	appsTemplatePath     = "nginx/apps.lite.conf.template"
	appsHookPath         = "nginx/apps-entrypoint.sh"
	liteComposePath      = "docker-compose.lite.yml"
	liteAppsOverridePath = "docker-compose.lite.apps.yml"
	liteUpPath           = "../../scripts/lite-up.sh"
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
	for _, name := range []string{"X-Org-Slug", "X-Org-ID", "Forwarded", "X-Forwarded-Prefix"} {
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

// The three application edges stop the same client-sent headers: what the
// production edge writes or deletes, and what the Helm ingress clears, the lite
// edge does too.
func TestAppsHostLiteEdgeCoversTheOtherEdgesHeaders(t *testing.T) {
	lite := nginxSetHeaders(appsWildcardBlock(t))
	prod, err := os.ReadFile("nginx/apps.conf.template")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for name := range nginxSetHeaders(string(prod)) {
		names = append(names, name)
	}
	ingress, err := os.ReadFile("../kubernetes/helm/openidx/templates/app-hosts-ingress.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cleared := regexp.MustCompile(`(?m)^\s*more_clear_input_headers (.*);$`).FindSubmatch(ingress)
	if cleared == nil {
		t.Fatal("the Helm ingress clears no client header; this test reads the wrong thing")
	}
	for _, name := range strings.Fields(string(cleared[1])) {
		names = append(names, strings.Trim(name, `"`))
	}
	if len(names) < 12 {
		t.Fatalf("read only %v from the other edges", names)
	}
	for _, name := range names {
		if _, ok := lite[name]; !ok {
			t.Errorf("a client-sent %s passes the lite edge and no other", name)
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

// composeServiceBlock returns the text of one service in a compose file, from
// its header to the next service's header.
func composeServiceBlock(t *testing.T, text, name string) string {
	t.Helper()
	loc := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(name) + `:\n`).FindStringIndex(text)
	if loc == nil {
		t.Fatalf("no %s service", name)
	}
	end := len(text)
	if next := regexp.MustCompile(`(?m)^  [a-z-]+:\n`).FindStringIndex(text[loc[1]:]); next != nil {
		end = loc[1] + next[0]
	}
	return text[loc[0]:end]
}

// The compose file wires the template, the hook, the certificate, and the
// apps domain to both services that read it (nginx and access-service, which
// builds the public host of a published application from it). The application
// port is not in the base file: Docker binds a published host port whether or
// not anything listens behind it, so an install without the apps domain would
// fail on a host where the port is taken. The override file publishes it, on
// 443 by default: sign-in works on no other browser port.
func TestAppsHostLiteComposeWiresTheEdge(t *testing.T) {
	body, err := os.ReadFile(liteComposePath)
	if err != nil {
		t.Fatalf("read %s: %v", liteComposePath, err)
	}
	console := composeServiceBlock(t, string(body), "admin-console")

	for _, want := range []string{
		"OPENIDX_APPS_DOMAIN=${OPENIDX_APPS_DOMAIN:-}",
		"./nginx/apps-entrypoint.sh:/docker-entrypoint.d/40-openidx-apps.sh:ro",
		"./nginx/apps.lite.conf.template:/etc/openidx/apps.conf.template:ro",
		"${OPENIDX_APPS_TLS_CERT:-/dev/null}:/etc/openidx/apps-tls/fullchain.pem:ro",
		"${OPENIDX_APPS_TLS_KEY:-/dev/null}:/etc/openidx/apps-tls/privkey.pem:ro",
	} {
		if !strings.Contains(console, want) {
			t.Errorf("admin-console is missing %q", want)
		}
	}
	if strings.Contains(console, "OPENIDX_APPS_BIND") {
		t.Error("the base compose file publishes the application port; it must be published only by the override file")
	}
	if !strings.Contains(console, `"${OPENIDX_CONSOLE_BIND:-0.0.0.0}:${OPENIDX_CONSOLE_PORT:-3000}:8080"`) {
		t.Error("the console's published port changed")
	}

	access := composeServiceBlock(t, string(body), "access-service")
	if !strings.Contains(access, "- ACCESS_APPS_DOMAIN=${OPENIDX_APPS_DOMAIN:-}") {
		t.Error("access-service must read the apps domain (ACCESS_APPS_DOMAIN) to build the public host of a published application")
	}

	override, err := os.ReadFile(liteAppsOverridePath)
	if err != nil {
		t.Fatalf("read %s: %v", liteAppsOverridePath, err)
	}
	overrideConsole := composeServiceBlock(t, string(override), "admin-console")
	if !strings.Contains(overrideConsole, `"${OPENIDX_APPS_BIND:-127.0.0.1}:${OPENIDX_APPS_PORT:-443}:8443"`) {
		t.Error("the override file must publish the application port on 127.0.0.1 unless OPENIDX_APPS_BIND says otherwise")
	}

	script, err := os.ReadFile(liteUpPath)
	if err != nil {
		t.Fatalf("read %s: %v", liteUpPath, err)
	}
	if !strings.Contains(string(script), liteAppsOverridePath) {
		t.Error("scripts/lite-up.sh must add the override file when the apps domain is set; otherwise the application port is never published by the script")
	}
}

// The edge refuses a request whose Host header is not the name nginx chose the
// server block by. An absolute-form request line names the host nginx matches
// on, and the edge forwards $http_host; without this check a client could send
// one name in the request line and another in Host, and access-service would
// route the second.
func TestAppsHostLiteAbsoluteRequestCannotChooseTheHost(t *testing.T) {
	block := appsWildcardBlock(t)
	template, err := os.ReadFile(appsTemplatePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(template), "map $http_host $apps_host_name {") {
		t.Error("the template must map the Host header to the bare name it names (port and trailing dot removed)")
	}
	if !regexp.MustCompile(`if \(\$apps_host_name != \$host\) \{\s*return 444;\s*\}`).MatchString(block) {
		t.Error("the application block must close (444) when the Host header is not the name nginx matched")
	}
}

// An application's paths are its own, those with the names of access-service's
// included: the block has one location, and it goes to access-service, which
// answers a name no application holds.
func TestAppsHostLiteRefusesNoApplicationPath(t *testing.T) {
	block := appsWildcardBlock(t)
	if got := regexp.MustCompile(`(?m)^\s*location [^{\n]*\{`).FindAllString(block, -1); len(got) != 1 ||
		strings.TrimSpace(got[0]) != "location / {" {
		t.Errorf("the application block should have location / alone, got %q", got)
	}
	if strings.Contains(block, "return 404") {
		t.Error("the application block should not answer 404 for a path")
	}
}

// edgeStub stands in for access-service and records every request the edge
// forwards.
type edgeStub struct {
	mu   sync.Mutex
	seen []edgeSeen
}

type edgeSeen struct {
	Host, Path string
	Header     http.Header
}

func (s *edgeStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.seen = append(s.seen, edgeSeen{Host: r.Host, Path: r.URL.Path, Header: r.Header.Clone()})
	s.mu.Unlock()
	_, _ = io.WriteString(w, "ok")
}

func (s *edgeStub) requests() []edgeSeen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]edgeSeen(nil), s.seen...)
}

const edgeName = "app.apps.example.test"

// startAppsEdge renders the application block for apps.example.test, points its
// upstream at stub and its listener at a free loopback port, and runs nginx in
// the foreground. It returns the address and a pool that trusts the certificate.
func startAppsEdge(t *testing.T, stub http.Handler) (string, *x509.CertPool) {
	t.Helper()
	nginxBin, err := exec.LookPath("nginx")
	if err != nil {
		t.Skip("nginx is not installed here")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is not installed here")
	}

	dir := t.TempDir()
	certDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(certDir, "fullchain.pem")
	gen := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
		"-nodes", "-days", "1", "-subj", "/CN=*.apps.example.test",
		"-addext", "subjectAltName=DNS:*.apps.example.test",
		"-keyout", filepath.Join(certDir, "privkey.pem"), "-out", certPath)
	if msg, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v: %s", err, msg)
	}

	upstream := httptest.NewServer(stub)
	t.Cleanup(upstream.Close)

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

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
	rendered, err := os.ReadFile(apps)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(rendered), "http://access-service:8007", "http://"+upstream.Listener.Addr().String())
	text = strings.ReplaceAll(text, "listen 8443", fmt.Sprintf("listen 127.0.0.1:%d", port))
	if err := os.WriteFile(apps, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, sub := range []string{"body", "proxy", "logs"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	conf := filepath.Join(dir, "nginx.conf")
	main := "daemon off;\npid " + filepath.Join(dir, "nginx.pid") + ";\nevents {}\nhttp {\n" +
		"  access_log off;\n" +
		"  client_body_temp_path " + dir + "/body;\n" +
		"  proxy_temp_path " + dir + "/proxy;\n" +
		"  include " + apps + ";\n" +
		"}\n"
	if err := os.WriteFile(conf, []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}

	var log bytes.Buffer
	cmd := exec.Command(nginxBin, "-p", dir, "-c", conf)
	cmd.Stdout = &log
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-exited:
			t.Fatalf("nginx exited at start: %s", log.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("nginx did not listen on %s: %s", addr, log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mustRead(t, certPath)) {
		t.Fatal("the generated certificate does not parse")
	}
	return addr, pool
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rawEdgeRequest sends request bytes over TLS, with the name the edge's
// certificate covers, and returns whatever comes back before the edge closes.
// An empty result means the edge closed without answering.
func rawEdgeRequest(t *testing.T, addr string, pool *x509.CertPool, request string) string {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, ServerName: edgeName})
	if err != nil {
		t.Fatalf("TLS to the application edge: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, request)
	resp, _ := io.ReadAll(conn)
	return string(resp)
}

// The edge, run for real: the assigned host reaches access-service with the
// edge's own forwarding headers, a client's organization and forwarding headers
// do not, a request that names another host is refused before anything is
// forwarded, and every path of an assigned host is forwarded.
func TestAppsHostLiteEdgeAgainstAStubUpstream(t *testing.T) {
	stub := &edgeStub{}
	addr, pool := startAppsEdge(t, stub)

	allowed := rawEdgeRequest(t, addr, pool,
		"GET /app/ok HTTP/1.1\r\n"+
			"Host: "+edgeName+"\r\n"+
			"X-Org-Slug: other-org\r\n"+
			"X-Org-ID: other-org\r\n"+
			"X-Forwarded-Prefix: /other\r\n"+
			"Forwarded: for=198.51.100.7;host=evil.example.test\r\n"+
			"X-Forwarded-For: 198.51.100.7\r\n"+
			"X-Forwarded-Proto: http\r\n"+
			"X-Forwarded-Host: evil.example.test\r\n"+
			"X-Real-IP: 198.51.100.7\r\n"+
			"Connection: close\r\n\r\n")
	if !strings.HasPrefix(allowed, "HTTP/1.1 200") {
		t.Fatalf("the assigned host was not answered: %q", allowed)
	}
	seen := stub.requests()
	if len(seen) != 1 {
		t.Fatalf("access-service saw %d requests, want 1", len(seen))
	}
	got := seen[0]
	if got.Host != edgeName || got.Path != "/app/ok" {
		t.Errorf("forwarded Host %q path %q, want %q /app/ok", got.Host, got.Path, edgeName)
	}
	for _, h := range []string{"X-Org-Slug", "X-Org-ID", "Forwarded", "X-Forwarded-Prefix"} {
		if v := got.Header.Values(h); len(v) != 0 {
			t.Errorf("client-sent %s reached access-service: %q", h, v)
		}
	}
	for h, want := range map[string]string{
		"X-Forwarded-For":   "127.0.0.1",
		"X-Real-IP":         "127.0.0.1",
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  edgeName,
	} {
		if v := got.Header.Get(h); v != want {
			t.Errorf("%s reached access-service as %q, want the edge's %q", h, v, want)
		}
	}

	// The same name in the request line is the same name: allowed.
	absolute := rawEdgeRequest(t, addr, pool,
		"GET https://"+edgeName+"/abs HTTP/1.1\r\nHost: "+edgeName+"\r\nConnection: close\r\n\r\n")
	if !strings.HasPrefix(absolute, "HTTP/1.1 200") {
		t.Errorf("an absolute-form request for the assigned host was not answered: %q", absolute)
	}

	// Refused: a name the edge does not serve, in either place it can be given.
	refused := map[string]string{
		"unknown Host": "GET /evil HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n",
		"absolute-form request line naming the assigned host with another Host header": "GET https://" + edgeName +
			"/evil HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n",
		"absolute-form request line naming another host": "GET https://evil.example.com/evil HTTP/1.1\r\nHost: " +
			edgeName + "\r\nConnection: close\r\n\r\n",
		"an upper-case Host for the assigned name": "GET /evil HTTP/1.1\r\nHost: APP.APPS.EXAMPLE.TEST\r\nConnection: close\r\n\r\n",
	}
	for name, request := range refused {
		if resp := rawEdgeRequest(t, addr, pool, request); strings.HasPrefix(resp, "HTTP/1.1 2") {
			t.Errorf("%s was answered: %q", name, resp)
		}
	}
	for _, r := range stub.requests() {
		if r.Path == "/evil" {
			t.Errorf("a refused request reached access-service: Host %q path %q", r.Host, r.Path)
		}
	}

	// Paths with the names of access-service's own are the application's.
	own := []string{"/metrics", "/health", "/healthcare", "/access/health", "/api/v1/accessories", "/api/v1/access/apps"}
	for _, path := range own {
		before := len(stub.requests())
		resp := rawEdgeRequest(t, addr, pool,
			"GET "+path+" HTTP/1.1\r\nHost: "+edgeName+"\r\nConnection: close\r\n\r\n")
		now := stub.requests()
		if !strings.HasPrefix(resp, "HTTP/1.1 200") || len(now) != before+1 || now[len(now)-1].Path != path {
			t.Errorf("%s on an application name: got %q, want it forwarded", path, resp)
		}
	}
}

// The changelog, the guide and the evidence table must not claim that every
// unowned name gets no answer: under the apps domain, access-service answers
// for paths no application owns. The guide must say how a change takes effect.
func TestAppsHostLiteDocsDescribeTheEdgeAccurately(t *testing.T) {
	files := []string{"../../changelog.d/lite-application-hosts.md", "../../docs/GETTING-STARTED.md", "../../docs/evidence/display-equals-enforcement.md"}
	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		text := strings.Join(strings.Fields(string(body)), " ")
		if strings.Contains(text, "name no application owns gets no answer") {
			t.Errorf("%s claims every unowned name gets no answer; only names outside the apps domain do", f)
		}
		if strings.Contains(text, "restart `admin-console`") || strings.Contains(text, "restart admin-console") {
			t.Errorf("%s says a restart applies changed environment; compose needs up -d to recreate the container", f)
		}
	}
	guide, _ := os.ReadFile("../../docs/GETTING-STARTED.md")
	if !strings.Contains(string(guide), "up -d admin-console access-service") {
		t.Error("the guide must say to recreate admin-console and access-service with up -d")
	}
}

// lite-up.sh says so when the apps domain is set and the port is one sign-in
// does not work on, and says nothing for 443 or without a domain.
func TestLiteUpWarnsWhenTheApplicationPortIsNot443(t *testing.T) {
	script, err := os.ReadFile(liteUpPath)
	if err != nil {
		t.Fatalf("read %s: %v", liteUpPath, err)
	}
	start := strings.Index(string(script), "# The application port is published only with the apps domain.")
	end := strings.Index(string(script), "# env_set KEY VALUE")
	if start < 0 || end < start {
		t.Fatal("cannot find the apps-domain block of lite-up.sh")
	}
	block := string(script)[start:end]
	for _, tc := range []struct {
		domain, port string
		warns        bool
	}{
		{"apps.example.test", "", false},
		{"apps.example.test", "443", false},
		{"apps.example.test", "8443", true},
		{"", "8443", false},
	} {
		cmd := exec.Command("bash", "-c", "set -euo pipefail\nCOMPOSE_ARGS=()\nAPPS_OVERRIDE=x.yml\nenv_get() { :; }\n"+block)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "OPENIDX_APPS_DOMAIN=" + tc.domain, "OPENIDX_APPS_PORT=" + tc.port}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("domain %q port %q: %v: %s", tc.domain, tc.port, err, out)
		}
		if got := strings.Contains(string(out), "forwards 443"); got != tc.warns {
			t.Errorf("domain %q port %q: warned=%v, want %v: %s", tc.domain, tc.port, got, tc.warns, out)
		}
	}
}
