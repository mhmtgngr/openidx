package docker

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/common/config"
	"gopkg.in/yaml.v3"
)

// The production install as the containers see it: docker-compose.prod.yml over
// docker-compose.yml, with the variables a first run of prod-up.sh writes.

type prodService struct {
	Image       string    `yaml:"image"`
	Command     any       `yaml:"command"`
	GroupAdd    []string  `yaml:"group_add"`
	Entrypoint  any       `yaml:"entrypoint"`
	Environment yaml.Node `yaml:"environment"`
	Ports       yaml.Node `yaml:"ports"`
	Profiles    []string  `yaml:"profiles"`
	Restart     string    `yaml:"restart"`
	Volumes     []string  `yaml:"volumes"`
}

type prodInstall struct {
	Services map[string]prodService `yaml:"services"`
}

var goServices = []string{
	"identity-service", "governance-service", "provisioning-service", "audit-service",
	"admin-api", "oauth-service", "access-service",
}

func prodFiles(t *testing.T) (base, prod prodInstall) {
	t.Helper()
	for name, into := range map[string]*prodInstall{"docker-compose.yml": &base, "docker-compose.prod.yml": &prod} {
		if err := yaml.Unmarshal([]byte(readAppsFile(t, name)), into); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	return base, prod
}

// prodVars is .env after a first run for openidx.example.com.
func prodVars(t *testing.T) map[string]string {
	t.Helper()
	env := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(env, []byte(readAppsFile(t, ".env.production")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("bash", "../../scripts/fill-env-secrets.sh", env).CombinedOutput(); err != nil {
		t.Fatalf("fill-env-secrets.sh: %v\n%s", err, out)
	}
	vars := map[string]string{}
	for _, kv := range regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)=(.*)$`).FindAllStringSubmatch(readAppsFile(t, env), -1) {
		vars[kv[1]] = kv[2]
	}
	vars["DOMAIN"] = "openidx.example.com"
	return vars
}

// expand replaces ${NAME}, ${NAME:-x}, ${NAME:+x} and ${NAME:?x} as Compose does.
func expand(s string, vars map[string]string) string {
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if !strings.HasPrefix(s[i:], "${") {
			out.WriteByte(s[i])
			continue
		}
		depth, end := 0, i+1
		for ; end < len(s); end++ {
			if s[end] == '{' {
				depth++
			} else if s[end] == '}' {
				if depth--; depth == 0 {
					break
				}
			}
		}
		name, rest, _ := strings.Cut(s[i+2:end], ":")
		value := vars[name]
		switch {
		case strings.HasPrefix(rest, "-") && value == "":
			value = expand(rest[1:], vars)
		case strings.HasPrefix(rest, "+") && value != "":
			value = expand(rest[1:], vars)
		}
		out.WriteString(value)
		i = end
	}
	return out.String()
}

func environmentOf(t *testing.T, name string, vars map[string]string) map[string]string {
	t.Helper()
	base, prod := prodFiles(t)
	env := map[string]string{}
	for _, svc := range []prodService{base.Services[name], prod.Services[name]} {
		switch svc.Environment.Kind {
		case yaml.SequenceNode:
			for _, item := range svc.Environment.Content {
				k, v, _ := strings.Cut(item.Value, "=")
				env[k] = expand(v, vars)
			}
		case yaml.MappingNode:
			for i := 0; i < len(svc.Environment.Content); i += 2 {
				env[svc.Environment.Content[i].Value] = expand(svc.Environment.Content[i+1].Value, vars)
			}
		}
	}
	if len(env) == 0 {
		t.Fatalf("%s has no environment", name)
	}
	return env
}

// A production service checks its settings before it starts and stops on the
// first install that does not meet them. This install did not, for any service.
func TestEveryServiceStartsWithTheProductionInstallsSettings(t *testing.T) {
	vars := prodVars(t)
	load := func(t *testing.T, name string, change map[string]string) error {
		t.Helper()
		for k, v := range environmentOf(t, name, vars) {
			t.Setenv(k, v)
		}
		for k, v := range change {
			t.Setenv(k, v)
		}
		cfg, err := config.Load(name)
		if err != nil {
			t.Fatalf("load: %v", err)
		}
		if !cfg.IsProduction() {
			t.Fatal("does not run as production, so the check below means nothing")
		}
		return cfg.ValidateProduction()
	}
	for _, name := range goServices {
		t.Run(name, func(t *testing.T) {
			if err := load(t, name, nil); err != nil {
				t.Errorf("refuses to start: %v", err)
			}
		})
		t.Run(name+" with plain Redis", func(t *testing.T) {
			if err := load(t, name, map[string]string{"REDIS_TLS_ENABLED": "false"}); err == nil {
				t.Error("starts with Redis traffic in the clear; the check above proves nothing")
			}
		})
	}
	t.Run("access-service with a Guacamole broker off the overlay", func(t *testing.T) {
		vars["GUACAMOLE_URL"] = "http://guacamole:8080/guacamole"
		defer delete(vars, "GUACAMOLE_URL")
		if err := load(t, "access-service", nil); err == nil || !strings.Contains(err.Error(), "guacamole_ziti_public_url") {
			t.Errorf("got %v, want a refusal that names guacamole_ziti_public_url", err)
		}
	})
}

// Every client of Redis carries the address of each role.
func TestProductionServicesUseTheThreeRedisRoles(t *testing.T) {
	vars := prodVars(t)
	for _, name := range goServices {
		env := environmentOf(t, name, vars)
		for setting, host := range map[string]string{
			"REDIS_URL": "redis:6379", "REDIS_RATELIMIT_URL": "redis-ratelimit:6379", "REDIS_REVOCATION_URL": "redis-revocation:6379",
		} {
			if !strings.HasSuffix(env[setting], "@"+host) {
				t.Errorf("%s: %s does not name %s with a password", name, setting, host)
			}
		}
		if env["JWT_SECRET"] != "" {
			t.Errorf("%s still gets the retired JWT_SECRET", name)
		}
	}
}

func TestProductionRedisInstances(t *testing.T) {
	_, prod := prodFiles(t)
	for name, want := range map[string][]string{
		// Evicting a login session or a revocation loses it without a trace.
		"redis":            {"--maxmemory-policy noeviction", "--save"},
		"redis-revocation": {"--maxmemory-policy noeviction", "--appendonly yes"},
		// Counters are disposable, and the instance an attacker can fill.
		"redis-ratelimit": {"--maxmemory-policy allkeys-lru"},
	} {
		var command string
		switch c := prod.Services[name].Command.(type) {
		case string:
			command = c
		case []any:
			for _, a := range c {
				command += " " + a.(string)
			}
		}
		command = strings.Join(strings.Fields(command), " ")
		for _, w := range append(want, "--requirepass", "--maxmemory ", "--port 0", "--tls-port 6379") {
			if !strings.Contains(command, w) {
				t.Errorf("%s does not run with %q: %s", name, w, command)
			}
		}
	}
}

// Browsers reach ports 80 and 443. Everything else is for the host itself.
func TestOnlyTheEdgeIsPublic(t *testing.T) {
	base, prod := prodFiles(t)
	vars := prodVars(t)
	names := map[string]bool{}
	for name := range base.Services {
		names[name] = true
	}
	for name := range prod.Services {
		names[name] = true
	}
	public := map[string][]string{}
	for name := range names {
		ports := append(slices.Clone(base.Services[name].Ports.Content), prod.Services[name].Ports.Content...)
		if tag := prod.Services[name].Ports.Tag; tag == "!override" || tag == "!reset" {
			ports = prod.Services[name].Ports.Content
		}
		if len(base.Services[name].Profiles)+len(prod.Services[name].Profiles) > 0 {
			continue // started only when asked for
		}
		for _, p := range ports {
			if port := expand(p.Value, vars); !strings.HasPrefix(port, "127.0.0.1:") {
				public[name] = append(public[name], port)
			}
		}
	}
	slices.Sort(public["nginx-proxy"])
	if !slices.Equal(public["nginx-proxy"], []string{"443:443", "80:80"}) {
		t.Errorf("nginx-proxy publishes %v, want 80 and 443", public["nginx-proxy"])
	}
	delete(public, "nginx-proxy")
	if len(public) > 0 {
		t.Errorf("reachable from outside this host: %v", public)
	}
}

// The user the images run as has no fixed number, so the internal certificate's
// key is readable by a group, and every service that serves with it joins that.
func TestServicesCanReadTheirCertificatesKey(t *testing.T) {
	gid := regexp.MustCompile(`SERVICES_GID:-(\d+)`).FindStringSubmatch(readAppsFile(t, "internal-certgen.sh"))
	if gid == nil {
		t.Fatal("internal-certgen.sh names no group for the services")
	}
	_, prod := prodFiles(t)
	for _, name := range append(slices.Clone(goServices), "gateway-service") {
		if !slices.Contains(prod.Services[name].GroupAdd, gid[1]) {
			t.Errorf("%s does not join group %s and cannot start with TLS", name, gid[1])
		}
	}
}

func TestLongRunningProductionServicesRestart(t *testing.T) {
	_, prod := prodFiles(t)
	for _, name := range append(slices.Clone(goServices), "nginx-proxy", "admin-console", "postgres", "redis") {
		if got := prod.Services[name].Restart; got != "always" && got != "unless-stopped" {
			t.Errorf("%s: restart %q", name, got)
		}
	}
}

func run(t *testing.T, env []string, name string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestInternalCertificates(t *testing.T) {
	ca, tls := t.TempDir(), t.TempDir()
	id := func(flag string) string { return strings.TrimSpace(mustRun(t, nil, "id", flag)) }
	issue := func(domain string) string {
		return mustRun(t, []string{"CA_DIR=" + ca, "TLS_DIR=" + tls, "DOMAIN=" + domain,
			"SERVICES_GID=" + id("-g"), "REDIS_UID=" + id("-u"), "POSTGRES_UID=" + id("-u"), "EDGE_UID=" + id("-u")}, "sh", "internal-certgen.sh")
	}
	issue("a.example.com")
	for name, host := range map[string]string{"services": "oauth-service", "redis": "redis-revocation", "postgres": "postgres", "edge": "a.example.com"} {
		crt := filepath.Join(tls, name, "tls.crt")
		if out, err := run(t, nil, "openssl", "verify", "-CAfile", filepath.Join(tls, "trust", "ca.crt"),
			"-verify_hostname", host, crt); err != nil {
			t.Errorf("%s does not verify for %s: %s", name, host, out)
		}
		if out, err := run(t, nil, "openssl", "verify", "-CAfile", filepath.Join(tls, "trust", "ca.crt"),
			"-verify_hostname", "other.example.com", crt); err == nil {
			t.Errorf("%s verifies for a name it was not issued for: %s", name, out)
		}
		mode := os.FileMode(0o400)
		if name == "services" {
			mode = 0o440 // for the group the services join
		}
		if info, err := os.Stat(filepath.Join(tls, name, "tls.key")); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s key: %v %v, want mode %o", name, info, err, mode)
		}
	}
	if out, _ := run(t, nil, "find", tls, "-name", "ca.key"); out != "" {
		t.Errorf("the CA's key is where the services can read it: %s", out)
	}

	if out := issue("a.example.com"); strings.Contains(out, "issued") || strings.Contains(out, "new CA") {
		t.Errorf("a second run replaced certificates: %s", out)
	}
	if out := issue("b.example.com"); !strings.Contains(out, "edge issued for b.example.com") || !strings.Contains(out, "services kept") {
		t.Errorf("a new name should replace the edge's certificate only: %s", out)
	}
}

func mustRun(t *testing.T, env []string, name string, args ...string) string {
	t.Helper()
	out, err := run(t, env, name, args...)
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
	return out
}

func TestEdgeEntrypoint(t *testing.T) {
	if _, err := exec.LookPath("envsubst"); err != nil {
		t.Skip("envsubst is not installed")
	}
	dir := t.TempDir()
	at := func(p string) string { return filepath.Join(dir, p) }
	put := func(p, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(at(p)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at(p), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := func(domain string) (string, error) {
		return run(t, []string{"DOMAIN=" + domain, "SITE_TEMPLATE=nginx/site.conf.template", "SITE_OUT=" + at("site.conf"),
			"EDGE_ACTIVE_DIR=" + at("active"), "EDGE_OWN_DIR=" + at("own"), "EDGE_LETSENCRYPT_DIR=" + at("le"),
			"EDGE_FALLBACK_DIR=" + at("internal")}, "sh", "nginx/edge-entrypoint.prod.sh", "--render-only")
	}
	serves := func(want string) {
		t.Helper()
		out, err := start("openidx.example.com")
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		for _, f := range []string{"fullchain.pem", "privkey.pem"} {
			if got := readAppsFile(t, at("active/"+f)); got != want {
				t.Errorf("%s is %q, want %q", f, got, want)
			}
		}
	}

	put("internal/tls.crt", "internal")
	put("internal/tls.key", "internal")
	serves("internal")
	put("le/openidx.example.com/fullchain.pem", "letsencrypt")
	serves("internal") // half a pair is none
	put("le/openidx.example.com/privkey.pem", "letsencrypt")
	serves("letsencrypt")
	put("own/fullchain.pem", "own")
	put("own/privkey.pem", "own")
	serves("own")

	site := readAppsFile(t, at("site.conf"))
	if strings.Contains(site, "${") || !strings.Contains(site, "server_name openidx.example.com;") || !strings.Contains(site, "$request_uri") {
		t.Error("the site was not written for the domain, or lost nginx's own variables")
	}
	for _, bad := range []string{"", "localhost", "a.example.com;", "a b.example.com", "A.example.com"} {
		if _, err := start(bad); err == nil {
			t.Errorf("DOMAIN=%q was accepted into nginx's configuration", bad)
		}
	}
}

func TestCertbotEntrypoint(t *testing.T) {
	dir := t.TempDir()
	fake := "#!/bin/sh\necho \"$@\" >>" + dir + "/calls\n[ -f " + dir + "/fail ] && exit 1\nmkdir -p " + dir + "/live/a.example.com\necho x >" + dir + "/live/a.example.com/fullchain.pem\n"
	if err := os.WriteFile(filepath.Join(dir, "certbot"), []byte(fake), 0o700); err != nil {
		t.Fatal(err)
	}
	start := func(env ...string) (string, error) {
		return run(t, append([]string{"PATH=" + dir + ":" + os.Getenv("PATH"), "CERTBOT_LIVE_DIR=" + dir + "/live", "CERTBOT_ONCE=true"}, env...),
			"sh", "scripts/certbot-entrypoint.sh")
	}
	if out, err := start("CERTBOT_DOMAIN=a.example.com", "CERTBOT_EMAIL=ops@example.com", "CERTBOT_EXTRA_DOMAINS=b.example.com,c.example.com"); err != nil || strings.Contains(out, "no certificate") {
		t.Errorf("%v: %s", err, out)
	}
	call := readAppsFile(t, filepath.Join(dir, "calls"))
	for _, want := range []string{"certonly", "--webroot --webroot-path /var/www/certbot", "--keep-until-expiring", "--non-interactive",
		"--domain a.example.com", "--domain b.example.com", "--domain c.example.com"} {
		if !strings.Contains(call, want) {
			t.Errorf("certbot is not called with %q: %s", want, call)
		}
	}
	if strings.Contains(call, "--staging") {
		t.Error("the staging environment is used without being asked for")
	}
	if err := os.WriteFile(filepath.Join(dir, "fail"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := start("CERTBOT_DOMAIN=a.example.com", "CERTBOT_EMAIL=ops@example.com", "CERTBOT_STAGING=true"); err != nil || !strings.Contains(out, "no certificate for a.example.com") {
		t.Errorf("a refusal should be said and tried again, got %v: %s", err, out)
	}
	if !strings.Contains(readAppsFile(t, filepath.Join(dir, "calls")), "--staging") {
		t.Error("CERTBOT_STAGING=true is ignored")
	}
	if _, err := start("CERTBOT_DOMAIN=a.example.com"); err == nil {
		t.Error("runs without an e-mail address")
	}
}

// Which service answers which prefix, over a connection whose certificate is
// checked, and with none of the caller's own forwarding headers believed.
func TestProductionEdgeRoutes(t *testing.T) {
	site, main := readAppsFile(t, "nginx/site.conf.template"), readAppsFile(t, "nginx/nginx.conf")
	for _, want := range []string{"proxy_ssl_verify on;", "proxy_ssl_trusted_certificate /internal-tls/trust/ca.crt;", "proxy_ssl_server_name on;"} {
		if !strings.Contains(main, want) {
			t.Errorf("nginx.conf lacks %q", want)
		}
	}
	if strings.Contains(site+main, "proxy_ssl_verify off") || strings.Contains(site, "proxy_add_x_forwarded_for") {
		t.Error("an upstream's certificate goes unchecked, or the caller's X-Forwarded-For is passed on")
	}
	routes := map[string]string{}
	for _, m := range regexp.MustCompile(`(?s)location (?:\^~ |= |~\* )?(\S+) \{(.*?)\n    \}`).FindAllStringSubmatch(site, -1) {
		if up := regexp.MustCompile(`set \$upstream (\S+);`).FindStringSubmatch(m[2]); up != nil {
			routes[m[1]] = up[1]
		}
	}
	for prefix, want := range map[string]string{
		"/api/v1/identity/": "https://identity-service:8001", "/api/v1/governance/": "https://governance-service:8002",
		"/api/v1/audit/": "https://audit-service:8004", "/api/v1/access/": "https://access-service:8007",
		"/api/": "https://admin-api:8005", "/oauth/": "https://oauth-service:8006", "/access/": "https://access-service:8007",
		"/.well-known/": "https://oauth-service:8006", "/.well-known/jwks.json": "https://oauth-service:8006",
		"/.well-known/openid-configuration": "https://oauth-service:8006",
		"/scim/v2/":                         "https://provisioning-service:8003", "/": "http://admin-console:8080",
	} {
		if routes[prefix] != want {
			t.Errorf("%s goes to %q, want %q", prefix, routes[prefix], want)
		}
	}
	for prefix, up := range routes {
		if strings.HasPrefix(up, "http://") && !strings.HasPrefix(up, "http://admin-console:") && !strings.HasPrefix(up, "http://guacamole:") {
			t.Errorf("%s goes to %s in the clear", prefix, up)
		}
	}
	for _, want := range []string{
		"return 301 https://$server_name$request_uri;", "listen 443 ssl http2;", "ssl_protocols TLSv1.2 TLSv1.3;", "ssl_ciphers ",
		"location = /health {", "proxy_cache_valid 200 5m;", "proxy_cache_valid 200 1h;",
	} {
		if !strings.Contains(site, want) {
			t.Errorf("the site lacks %q", want)
		}
	}
	// The server's own set, and again wherever an add_header replaces it.
	for _, h := range []string{"X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Content-Security-Policy",
		`Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`} {
		if n := strings.Count(site, "add_header "+h); n != 3 {
			t.Errorf("%s is set %d times, want 3", h, n)
		}
	}
}

// The backup job had neither the shell its script asked for nor pg_dump, wrote
// empty files and reported success.
func TestBackupScriptRuns(t *testing.T) {
	bin, dir := t.TempDir(), t.TempDir()
	dump := func(body string) {
		t.Helper()
		script := "#!/bin/sh\n[ \"$PGPASSWORD\" = secret ] || exit 9\necho \"$@\" >" + bin + "/args\nwhile [ \"$1\" != --file ]; do shift; done\n" + body
		if err := os.WriteFile(filepath.Join(bin, "pg_dump"), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	backup := func() (string, error) {
		return run(t, []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "BACKUP_DIR=" + dir, "POSTGRES_PASSWORD=secret", "BACKUP_RETENTION_DAYS=7"},
			"sh", "scripts/backup.sh")
	}
	files := func() []string {
		t.Helper()
		found, err := filepath.Glob(filepath.Join(dir, "*"))
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	old := filepath.Join(dir, "openidx_backup_20200101_020000.sql.gz")
	if err := os.WriteFile(old, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	long := time.Now().AddDate(0, 0, -30)
	if err := os.Chtimes(old, long, long); err != nil {
		t.Fatal(err)
	}

	for name, body := range map[string]string{
		"pg_dump fails":      "echo half >\"$2\"; exit 1\n",
		"the dump is cut":    "echo half >\"$2\"\n",
		"nothing was dumped": ": >\"$2\"\n",
	} {
		dump(body)
		if out, err := backup(); err == nil || !strings.Contains(out, "ERROR") {
			t.Errorf("%s: reported as a success: %s", name, out)
		}
		if got := files(); !slices.Equal(got, []string{old}) {
			t.Errorf("%s: left %v, want the earlier backup alone", name, got)
		}
	}

	dump("echo warning >&2; printf 'data\\n-- PostgreSQL database dump complete\\n' >\"$2\"\n")
	if out, err := backup(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got := files()
	if len(got) != 1 || got[0] == old || !regexp.MustCompile(`openidx_backup_\d{8}_\d{6}\.sql\.gz$`).MatchString(got[0]) {
		t.Fatalf("got %v, want one new backup and the old one deleted", got)
	}
	if info, err := os.Stat(got[0]); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the backup is readable by others: %v %v", info, err)
	}
	if out := mustRun(t, nil, "gunzip", "-c", got[0]); out != "data\n-- PostgreSQL database dump complete\n" {
		t.Errorf("the backup holds %q", out)
	}
	args := readAppsFile(t, filepath.Join(bin, "args"))
	if !strings.Contains(args, "--create --clean --if-exists") || strings.Contains(args, "--no-acl") || strings.Contains(args, "--no-owner") {
		t.Errorf("without owners and grants the services cannot use the restored database: pg_dump %s", args)
	}
}

// The job runs in the database server's own image: pg_dump refuses a newer
// server, and nothing has to be downloaded when the container starts.
func TestBackupJobHasItsTools(t *testing.T) {
	base, prod := prodFiles(t)
	job := prod.Services["backup-scheduler"]
	if job.Image != base.Services["postgres"].Image {
		t.Errorf("backup-scheduler runs %s, the server %s", job.Image, base.Services["postgres"].Image)
	}
	command, ok := job.Command.([]any)
	if !ok || len(command) != 1 {
		t.Fatalf("unexpected command %v", job.Command)
	}
	for _, want := range []string{"$$BACKUP_SCHEDULE /bin/sh /scripts/backup.sh", "exec crond -f"} {
		if !strings.Contains(command[0].(string), want) {
			t.Errorf("the job does not run %q: %s", want, command[0])
		}
	}
}
