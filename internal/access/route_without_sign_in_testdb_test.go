package access

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/config"
)

// The route API says which settings a route without sign-in leaves out, and
// stops saying it once the route asks.
func TestTheRouteAPINamesTheChecksARouteLeavesOut(t *testing.T) {
	f := newAdminGateFixture(t)
	// A location service is named, so allowed_countries draws no warning of its own.
	e := f.serveWith(t, f.db, &config.Config{Environment: "production", GeoIPServiceURL: "http://geo.example.com"})
	admin := e.caller(f.adminA, f.orgA, "admin")
	warning := func(method, path, body string, want int) (string, string) {
		t.Helper()
		code, answer := e.do(admin, method, path, body)
		if code != want {
			t.Fatalf("%s %s: %d %s", method, body, code, answer)
		}
		var a struct{ ID, Warning string }
		if err := json.Unmarshal([]byte(answer), &a); err != nil {
			t.Fatal(err)
		}
		return a.ID, a.Warning
	}

	id, got := warning("POST", "/api/v1/access/routes", `{"name":"open-`+f.suffix+`","from_url":"https://open-`+f.suffix+
		`.example.test","to_url":"http://app.internal:8080","require_auth":false,"allowed_roles":["staff"],"allowed_countries":["TR"]}`, 201)
	if !strings.Contains(got, "not enforced: allowed_roles, allowed_countries.") {
		t.Errorf("create: warning %q", got)
	}
	path := "/api/v1/access/routes/" + id
	if _, got = warning("PUT", path, `{"require_device_trust":true}`, 200); !strings.Contains(got, "require_device_trust") {
		t.Errorf("update without sign-in: warning %q", got)
	}
	if _, got = warning("PUT", path, `{"require_auth":true}`, 200); strings.Contains(got, "not enforced") {
		t.Errorf("a route that asks for sign-in: warning %q", got)
	}
}
