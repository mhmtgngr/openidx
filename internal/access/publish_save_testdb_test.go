package access

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

// Every address an organization's administrator types in is judged when it is
// saved, not only when it is connected. This test is the list of those fields:
// a new field that takes an address belongs in it.

// configRecorder is a fake overlay controller that records the address of every
// host.v1 config written to it and refuses everything else.
type configRecorder struct {
	mu        sync.Mutex
	addresses []string
}

func (r *configRecorder) manager(t *testing.T) *ZitiManager {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/configs") {
			var body struct {
				Data struct {
					Address string `json:"address"`
				} `json:"data"`
			}
			raw, _ := io.ReadAll(req.Body)
			_ = json.Unmarshal(raw, &body)
			r.mu.Lock()
			r.addresses = append(r.addresses, body.Data.Address)
			r.mu.Unlock()
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return &ZitiManager{logger: zap.NewNop(), mgmtToken: "fake", mgmtClient: srv.Client(),
		cfg: &config.Config{ZitiCtrlURL: srv.URL}, initialized: true,
		hostedServices: map[string]*hostedService{}}
}

func (r *configRecorder) written() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.addresses...)
}

func TestEveryPublishFieldRefusesThePlatformAndTakesAPrivateTarget(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	dns := newFakeDNS(map[string]string{
		"app.corp.example":  "10.0.0.5",
		"db.corp.example":   "10.0.0.20",
		"evil.corp.example": "10.0.0.20",
	})
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")
	ctrl := &configRecorder{}
	e.svc.SetZitiManager(ctrl.manager(t))
	e.svc.featureManager = &FeatureManager{logger: zap.NewNop(), db: f.db}
	admin := e.caller(f.adminA, f.orgA, "admin")

	const good = "http://app.corp.example:8080"
	bad := []string{"http://127.0.0.1:9000", "http://169.254.169.254", "http://evil.corp.example:8080", "http://db.corp.example"}
	badHosts := []string{"127.0.0.1", "169.254.169.254", "evil.corp.example", "db.corp.example"}

	refused := func(name string, code int, body string) {
		t.Helper()
		if code != http.StatusBadRequest || !strings.Contains(body, `"target_refused"`) {
			t.Errorf("%s: %d %s, want 400 target_refused", name, code, body)
		}
		if strings.Contains(body, "10.0.0.20") {
			t.Errorf("%s: the refusal tells where a name resolved: %s", name, body)
		}
	}
	count := func(query string, args ...interface{}) int {
		t.Helper()
		var n int
		if err := f.db.Pool.QueryRow(f.ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	seq := 0
	unique := func(p string) string {
		seq++
		return p + "-" + f.suffix + "-" + string(rune('a'+seq%26)) + string(rune('a'+seq/26))
	}
	host := func(n string) string { return n + ".example.test" }

	// Each case builds a request that stores address in one field.
	cases := []struct {
		field        string
		method, path string
		body         func(name, address string) string
		// stored counts the rows that hold an address after the request.
		stored string
	}{
		{"register target_url", http.MethodPost, "/api/v1/access/apps", func(n, a string) string {
			return `{"name":"` + n + `","target_url":"` + a + `"}`
		}, `SELECT COUNT(*) FROM published_apps WHERE name=$1`},
		{"register spec_url", http.MethodPost, "/api/v1/access/apps", func(n, a string) string {
			return `{"name":"` + n + `","target_url":"` + good + `","spec_url":"` + a + `/openapi.json"}`
		}, `SELECT COUNT(*) FROM published_apps WHERE name=$1`},
		{"route to_url", http.MethodPost, "/api/v1/access/routes", func(n, a string) string {
			return `{"name":"` + n + `","from_url":"https://` + host(n) + `","to_url":"` + a + `"}`
		}, `SELECT COUNT(*) FROM proxy_routes WHERE name=$1`},
		{"route remote_host", http.MethodPost, "/api/v1/access/routes", func(n, a string) string {
			h := strings.TrimPrefix(a, "http://")
			h, _, _ = strings.Cut(h, ":")
			return `{"name":"` + n + `","from_url":"https://` + host(n) + `","to_url":"` + good + `","route_type":"ssh","remote_host":"` + h + `","remote_port":22}`
		}, `SELECT COUNT(*) FROM proxy_routes WHERE name=$1`},
		{"quick create target_url", http.MethodPost, "/api/v1/access/services/quick-create", func(n, a string) string {
			return `{"name":"` + n + `","target_url":"` + a + `","domain":"` + host(n) + `"}`
		}, `SELECT COUNT(*) FROM proxy_routes WHERE name=$1`},
		{"bulk to_url", http.MethodPost, "/api/v1/access/routes/bulk", func(n, a string) string {
			return `{"routes":[{"name":"` + n + `","from_url":"https://` + host(n) + `","to_url":"` + a + `"}]}`
		}, `SELECT COUNT(*) FROM proxy_routes WHERE name=$1`},
		{"pool member host", http.MethodPost, "/api/v1/access/upstream-pools", func(n, a string) string {
			h := strings.TrimPrefix(a, "http://")
			h, _, _ = strings.Cut(h, ":")
			return `{"name":"` + n + `","members":[{"host":"` + h + `","port":8080}]}`
		}, `SELECT COUNT(*) FROM upstream_pools WHERE name=$1`},
	}
	for _, tc := range cases {
		name := unique("ok")
		code, body := e.do(admin, tc.method, tc.path, tc.body(name, good))
		if code >= 300 || count(tc.stored, name) != 1 {
			t.Errorf("%s: a private target: %d %s, want it stored", tc.field, code, body)
		}
		for i, a := range bad {
			name := unique("no")
			code, body := e.do(admin, tc.method, tc.path, tc.body(name, a))
			refused(tc.field+" "+badHosts[i], code, body)
			if !strings.Contains(body, badHosts[i]) {
				t.Errorf("%s: the refusal does not name the host %s: %s", tc.field, badHosts[i], body)
			}
			if n := count(tc.stored, name); n != 0 {
				t.Errorf("%s %s: %d rows were written for a refused address", tc.field, a, n)
			}
		}
	}

	// Route update: the stored target is judged whichever field is written.
	routeURL := "/api/v1/access/routes/" + f.routeA
	if code, body := e.do(admin, http.MethodPut, routeURL, `{"to_url":"`+good+`"}`); code != http.StatusOK {
		t.Errorf("update to a private target: %d %s", code, body)
	}
	for _, a := range bad {
		code, body := e.do(admin, http.MethodPut, routeURL, `{"to_url":"`+a+`"}`)
		refused("update to_url "+a, code, body)
	}
	code, body := e.do(admin, http.MethodPut, routeURL, `{"remote_host":"127.0.0.1"}`)
	refused("update remote_host", code, body)
	if n := count(`SELECT COUNT(*) FROM proxy_routes WHERE id=$1::uuid AND to_url=$2`, f.routeA, good); n != 1 {
		t.Errorf("a refused update changed the route")
	}
	// A route stored before with a refused target (route B's loopback) cannot
	// be edited while it stays in service, and can be switched off.
	adminB := e.caller(f.adminB, f.orgB, "admin")
	code, body = e.do(adminB, http.MethodPut, "/api/v1/access/routes/"+f.routeB, `{"description":"x"}`)
	refused("edit of a stored refused target", code, body)
	if code, body := e.do(adminB, http.MethodPut, "/api/v1/access/routes/"+f.routeB, `{"enabled":false}`); code != http.StatusOK {
		t.Errorf("switching off a route with a refused target: %d %s", code, body)
	}

	// Pool member add.
	var poolID string
	if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO upstream_pools (name, org_id) VALUES ($1, $2::uuid) RETURNING id::text`,
		"add-"+f.suffix, f.orgA).Scan(&poolID); err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	members := "/api/v1/access/upstream-pools/" + poolID + "/members"
	if code, body := e.do(admin, http.MethodPost, members, `{"host":"app.corp.example","port":8080}`); code >= 300 {
		t.Errorf("add a private pool member: %d %s", code, body)
	}
	code, body = e.do(admin, http.MethodPost, members, `{"host":"db.corp.example","port":5432}`)
	refused("add pool member", code, body)

	// Publish and publish-paths: an app stored before the check is judged when
	// it is published.
	seedApp := func(target string) (string, string) {
		name := unique("pub")
		var id string
		if err := f.db.Pool.QueryRow(f.ctx, `
			INSERT INTO published_apps (name, target_url, status, org_id) VALUES ($1, $2, 'discovered', $3::uuid) RETURNING id::text`,
			name, target, f.orgA).Scan(&id); err != nil {
			t.Fatalf("seed app: %v", err)
		}
		return id, name
	}
	for _, publish := range []struct{ path, body string }{
		{"/publish-app", `{"public_host":"%s"}`},
		{"/publish", `{"from_url_prefix":"%s","path_ids":["00000000-0000-0000-0000-000000000000"]}`},
		{"/consolidate", `{}%.0s`},
	} {
		id, name := seedApp("http://127.0.0.1:9000")
		body := strings.Replace(publish.body, "%s", host(name), 1)
		body = strings.TrimSuffix(body, "%.0s")
		if publish.path == "/consolidate" {
			// consolidate only runs on a published app.
			if _, err := f.db.Pool.Exec(f.ctx, `UPDATE published_apps SET public_host=$1 WHERE id=$2::uuid`, host(name), id); err != nil {
				t.Fatalf("seed public host: %v", err)
			}
		}
		code, resp := e.do(admin, http.MethodPost, "/api/v1/access/apps/"+id+publish.path, body)
		refused(publish.path, code, resp)
		if n := count(`SELECT COUNT(*) FROM proxy_routes WHERE from_url=$1`, "https://"+host(name)); n != 0 {
			t.Errorf("%s wrote a route for a refused target", publish.path)
		}
		if publish.path == "/publish-app" {
			okID, okName := seedApp(good)
			if code, resp := e.do(admin, http.MethodPost, "/api/v1/access/apps/"+okID+publish.path, `{"public_host":"`+host(okName)+`"}`); code != http.StatusOK {
				t.Errorf("publishing a private target: %d %s", code, resp)
			}
		}
	}

	// The fields that reach the overlay or the gateway without a route row.
	for _, tc := range []struct{ field, path, body string }{
		{"overlay service host", "/api/v1/access/ziti/services", `{"name":"svc-` + f.suffix + `","host":"%s","port":80}`},
		{"enable overlay on route", "/api/v1/access/ziti/routes/" + f.routeA + "/enable", `{"service_name":"r-` + f.suffix + `","host":"%s","port":80}`},
		{"ziti feature host", "/api/v1/access/services/" + f.routeA + "/features/ziti/enable", `{"ziti_host":"%s","ziti_port":80}`},
		{"guacamole feature host", "/api/v1/access/services/" + f.routeA + "/features/guacamole/enable", `{"guacamole_protocol":"ssh","guacamole_host":"%s","guacamole_port":22}`},
	} {
		for _, h := range []string{"127.0.0.1", "db.corp.example"} {
			code, body := e.do(admin, http.MethodPost, tc.path, strings.Replace(tc.body, "%s", h, 1))
			refused(tc.field+" "+h, code, body)
		}
	}
	if got := ctrl.written(); len(got) != 0 {
		t.Errorf("a refused host was written to the controller: %v", got)
	}
	// Allowed: the overlay is told the address the name was judged at.
	code, body = e.do(admin, http.MethodPost, "/api/v1/access/ziti/routes/"+f.routeA+"/enable",
		`{"service_name":"r-`+f.suffix+`","host":"app.corp.example","port":80}`)
	if strings.Contains(body, `"target_refused"`) {
		t.Errorf("enable overlay with a private host: %d %s", code, body)
	}
	if got := ctrl.written(); len(got) != 1 || got[0] != "10.0.0.5" {
		t.Errorf("host.v1 written with %v, want the judged address 10.0.0.5", got)
	}
}

// A route keeps the address its name was judged at when it was saved, and that
// address is what another component is told.
func TestASavedRouteIsWrittenToTheHopAndTheEdgeAsTheAddressItWasJudgedAt(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	dns := newFakeDNS(map[string]string{
		"app.corp.example": "10.0.0.5",
		"db.corp.example":  "10.0.0.20",
	})
	pinPublishGuard(t, dns, &fakeNet{})
	withPlatformHosts(t, "postgres://oidx@db.corp.example:5432/oidx")
	admin := e.caller(f.adminA, f.orgA, "admin")

	hopHost := "hop-" + f.suffix + ".example.test"
	if code, body := e.do(admin, http.MethodPost, "/api/v1/access/routes",
		`{"name":"hop-`+f.suffix+`","from_url":"https://`+hopHost+`","to_url":"https://app.corp.example","hosting_mode":"hop"}`); code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, body)
	}
	// The name now names the platform's database.
	dns.set("app.corp.example", "10.0.0.20")
	// A second hop route whose stored target is the access service's loopback.
	badHost := "bad-" + f.suffix + ".example.test"
	if _, err := f.db.Pool.Exec(f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, $3, 'https://db.corp.example', true)`, f.orgA, "bad-"+f.suffix, "https://"+badHost); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE proxy_routes SET ziti_enabled=true, browzer_enabled=true, hosting_mode='hop',
		ziti_service_name=name WHERE from_url IN ($1, $2)`, "https://"+hopHost, "https://"+badHost); err != nil {
		t.Fatalf("enable BrowZer: %v", err)
	}

	tm := &BrowZerTargetManager{db: f.db, logger: zap.NewNop()}
	raw, err := tm.GenerateBrowZerHopConfig(f.ctx)
	if err != nil {
		t.Fatalf("hop config: %v", err)
	}
	blocks := strings.Split(string(raw), "\nserver {")
	block := func(host string) string {
		for _, b := range blocks {
			if strings.Contains(b, "Host "+host+";") || strings.Contains(b, "# "+host+"\n") {
				return b
			}
		}
		t.Fatalf("no hop block for %s:\n%s", host, raw)
		return ""
	}
	if b := block(hopHost); !strings.Contains(b, "proxy_pass https://10.0.0.5;") || !strings.Contains(b, "proxy_ssl_name "+hopHost+";") {
		t.Errorf("the hop is not pinned to the judged address with the route's own name:\n%s", b)
	}
	if b := block(badHost); !strings.Contains(b, "return 502;") || strings.Contains(b, "proxy_pass") {
		t.Errorf("a refused target is still proxied:\n%s", b)
	}
	if strings.Contains(string(raw), "db.corp.example") || strings.Contains(string(raw), "10.0.0.20") {
		t.Errorf("the platform's database is in the hop configuration:\n%s", raw)
	}

	// The edge: a pool-backed route. A platform member is left out, and a route
	// with nothing left to serve it is not rendered.
	pool := func(name string, hosts ...string) string {
		var id string
		if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO upstream_pools (name, org_id) VALUES ($1, $2::uuid) RETURNING id::text`,
			name+"-"+f.suffix, f.orgA).Scan(&id); err != nil {
			t.Fatalf("seed pool: %v", err)
		}
		for _, h := range hosts {
			if _, err := f.db.Pool.Exec(f.ctx, `INSERT INTO upstream_pool_members (pool_id, host, port, weight, org_id)
				VALUES ($1::uuid, $2, 8080, 1, $3::uuid)`, id, h, f.orgA); err != nil {
				t.Fatalf("seed member: %v", err)
			}
		}
		return id
	}
	dns.set("member.corp.example", "10.0.0.6")
	edge := func(name, toURL, poolID string) {
		if _, err := f.db.Pool.Exec(f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth, upstream_pool_id)
			VALUES ($1::uuid, $2, $3, $4, false, $5::uuid)`, f.orgA, name+"-"+f.suffix,
			"https://"+name+"-"+f.suffix+".example.test", toURL, poolID); err != nil {
			t.Fatalf("seed edge route: %v", err)
		}
	}
	edge("mixed", "http://10.0.0.9", pool("mixed", "member.corp.example", "db.corp.example", "127.0.0.1"))
	edge("fallback", "http://db.corp.example", pool("fallback", "10.0.0.7"))
	edge("none", "http://db.corp.example", pool("none", "db.corp.example"))
	objs, err := BuildEdgeRoutesForPools(f.ctx, f.db, zap.NewNop(), "")
	if err != nil {
		t.Fatalf("edge routes: %v", err)
	}
	var all strings.Builder
	for _, o := range objs {
		all.Write(o.body)
		all.WriteByte('\n')
	}
	got := all.String()
	for _, want := range []string{`"10.0.0.6:8080"`, `"10.0.0.7:8080"`, "fallback-" + f.suffix} {
		if !strings.Contains(got, want) {
			t.Errorf("edge configuration lacks %s:\n%s", want, got)
		}
	}
	for _, not := range []string{"db.corp.example", "10.0.0.20", "127.0.0.1", "member.corp.example", "none-" + f.suffix} {
		if strings.Contains(got, not) {
			t.Errorf("edge configuration carries %s:\n%s", not, got)
		}
	}
}
