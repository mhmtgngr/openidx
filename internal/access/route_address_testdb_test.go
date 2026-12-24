package access

import (
	"net/http"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/config"
)

// A route at one of OpenIDX's own hosts, or at a name services call each other
// by, is silently not an application host, so saving one is refused. A route
// already stored keeps working.
func TestARouteAddressThatCanNeverBeAnApplicationHostIsRefusedWhenSaved(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serveWith(t, f.db, &config.Config{
		Environment:       "production",
		AccessProxyDomain: "proxy.example.test",
		PublicBaseURL:     "https://console.example.test",
		OAuthIssuer:       "https://login.example.test",
	})
	pinPublishGuard(t, newFakeDNS(map[string]string{"app.corp.example": "10.0.0.5"}), &fakeNet{})
	admin := e.caller(f.adminA, f.orgA, "admin")
	const to = "http://app.corp.example:8080"

	count := func(name string) (n int) {
		t.Helper()
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT count(*) FROM proxy_routes WHERE name = $1`, name).Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}
	seq := 0
	unique := func() string {
		seq++
		return "addr-" + f.suffix + "-" + string(rune('a'+seq%26)) + string(rune('a'+seq/26))
	}

	saves := []struct {
		how  string
		path string
		body func(name, scheme, host string) string
	}{
		{"create", "/api/v1/access/routes", func(n, s, h string) string {
			return `{"name":"` + n + `","from_url":"` + s + h + `","to_url":"` + to + `"}`
		}},
		{"quick create", "/api/v1/access/services/quick-create", func(n, _, h string) string {
			return `{"name":"` + n + `","target_url":"` + to + `","domain":"` + h + `"}`
		}},
		{"bulk", "/api/v1/access/routes/bulk", func(n, s, h string) string {
			return `{"routes":[{"name":"` + n + `-ok","from_url":"https://` + n + `-ok.example.test","to_url":"` + to + `"},
				{"name":"` + n + `","from_url":"` + s + h + `","to_url":"` + to + `"}]}`
		}},
	}
	refused := map[string]string{
		"console.example.test":      "one of OpenIDX's own hosts",
		"Login.Example.test.:8443":  "one of OpenIDX's own hosts",
		"proxy.example.test":        "one of OpenIDX's own hosts",
		"intranet":                  "internal name",
		"10.0.0.3":                  "internal name",
		"wiki.default.svc":          "internal name",
		"x-access-service.openidx":  "internal name",
		"user@console.example.test": "one of OpenIDX's own hosts",
	}
	for _, save := range saves {
		for host, reason := range refused {
			if save.how == "quick create" && strings.Contains(host, "@") {
				continue
			}
			name := unique()
			code, body := e.do(admin, http.MethodPost, save.path, save.body(name, "https://", host))
			if code != http.StatusBadRequest || !strings.Contains(body, "from_url_refused") || !strings.Contains(body, reason) {
				t.Errorf("%s at %s: %d %s, want 400 naming %q", save.how, host, code, body, reason)
			}
			if count(name)+count(name+"-ok") != 0 {
				t.Errorf("%s at %s: a row was written", save.how, host)
			}
		}
		name := unique()
		if code, body := e.do(admin, http.MethodPost, save.path, save.body(name, "https://", name+".example.test")); code >= 300 || count(name) != 1 {
			t.Errorf("%s at an application's host: %d %s, want it saved", save.how, code, body)
		}
	}
	// A from_url without a scheme names a host too.
	name := unique()
	if code, body := e.do(admin, http.MethodPost, "/api/v1/access/routes",
		`{"name":"`+name+`","from_url":"console.example.test/x","to_url":"`+to+`"}`); code != http.StatusBadRequest {
		t.Errorf("a schemeless console address: %d %s, want 400", code, body)
	}
	// Another protocol's address is not an application host's to begin with.
	name = unique()
	if code, body := e.do(admin, http.MethodPost, "/api/v1/access/routes",
		`{"name":"`+name+`","from_url":"ssh://10.0.0.7:22","to_url":"`+to+`","route_type":"ssh"}`); code >= 300 {
		t.Errorf("an ssh address: %d %s, want it saved", code, body)
	}

	// A route stored before the check keeps working: it can be edited, with
	// its address sent back unchanged, and moved to an application's host. A
	// route cannot be moved to a refused one.
	var stored string
	if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url)
		VALUES ($1::uuid, $2, 'http://stored-intranet', $3) RETURNING id::text`, f.orgA, "stored-"+f.suffix, to).Scan(&stored); err != nil {
		t.Fatalf("seed: %v", err)
	}
	url := "/api/v1/access/routes/" + stored
	for _, body := range []string{`{"description":"kept"}`, `{"from_url":"http://stored-intranet","description":"same"}`,
		`{"from_url":"http://stored-intranet/path"}`} {
		if code, resp := e.do(admin, http.MethodPut, url, body); code != http.StatusOK {
			t.Errorf("update %s of a stored route: %d %s", body, code, resp)
		}
	}
	code, body := e.do(admin, http.MethodPut, url, `{"from_url":"https://console.example.test"}`)
	if code != http.StatusBadRequest || !strings.Contains(body, "from_url_refused") {
		t.Errorf("moving a route to the console's host: %d %s, want 400", code, body)
	}
	if code, body := e.do(admin, http.MethodPut, url, `{"from_url":"https://moved-`+f.suffix+`.example.test"}`); code != http.StatusOK {
		t.Errorf("moving a route to an application's host: %d %s", code, body)
	}
}
