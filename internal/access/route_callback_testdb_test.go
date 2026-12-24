package access

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/openidx/openidx/internal/common/config"
)

// A route made or edited through the route API could not sign anyone in: only
// publishing put the host's sign-in return address on the access-proxy client,
// so /oauth/authorize refused it until someone edited the client by hand.
func TestARouteSavedThroughTheRouteAPIRegistersItsSignInAddress(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serveWith(t, f.db, &config.Config{Environment: "production", PublicBaseURL: "https://openidx.example.test"})
	admin := e.caller(f.adminA, f.orgA, "admin")

	registered := func(t *testing.T) []string {
		t.Helper()
		var raw []byte
		if err := f.db.Pool.QueryRow(f.ctx,
			`SELECT redirect_uris FROM oauth_clients WHERE client_id = 'access-proxy'`).Scan(&raw); err != nil {
			t.Fatalf("read the access-proxy client: %v", err)
		}
		var uris []string
		if err := json.Unmarshal(raw, &uris); err != nil {
			t.Fatal(err)
		}
		return uris
	}
	before := len(registered(t))
	// onClient counts the entries that are exactly the address of host.
	onClient := func(t *testing.T, host string) (n int) {
		t.Helper()
		for _, u := range registered(t) {
			if u == "https://"+host+"/access/.auth/callback" {
				n++
			}
		}
		return n
	}
	host := func(name string) string { return name + "-" + f.suffix + ".example.test" }
	const target = `"to_url":"http://app.internal.example"`
	save := func(t *testing.T, method, path, body string, want int) string {
		t.Helper()
		code, answer := e.do(admin, method, path, body)
		if code != want {
			t.Fatalf("%s %s %s: %d %q, want %d", method, path, body, code, answer, want)
		}
		if strings.Contains(answer, "warning") {
			t.Errorf("%s %s: unexpected warning in %q", method, path, answer)
		}
		return answer
	}
	created := func(t *testing.T, body string) string {
		t.Helper()
		var r struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal([]byte(save(t, "POST", "/api/v1/access/routes", body, http.StatusCreated)), &r); err != nil {
			t.Fatal(err)
		}
		return r.ID
	}

	// Create: the host as it is matched (lower case), with the port only where
	// the address has one that a browser would send.
	id := created(t, `{"name":"c1-`+f.suffix+`","from_url":"https://C1-`+f.suffix+`.Example.Test/app",`+target+`}`)
	created(t, `{"name":"c2-`+f.suffix+`","from_url":"https://`+host("c2")+`:8443",`+target+`}`)
	created(t, `{"name":"c3-`+f.suffix+`","from_url":"https://`+host("c3")+`:443",`+target+`}`)
	for _, want := range []string{host("c1"), host("c2") + ":8443", host("c3")} {
		if n := onClient(t, want); n != 1 {
			t.Errorf("create: %s is on the client %d times, want once", want, n)
		}
	}

	// Update to a new host adds it; saving again adds nothing more.
	body := `{"from_url":"https://` + host("u1") + `"}`
	save(t, "PUT", "/api/v1/access/routes/"+id, body, http.StatusOK)
	save(t, "PUT", "/api/v1/access/routes/"+id, body, http.StatusOK)
	if n := onClient(t, host("u1")); n != 1 {
		t.Errorf("update: the new host is on the client %d times, want once", n)
	}

	// Quick create.
	save(t, "POST", "/api/v1/access/services/quick-create",
		`{"name":"q1-`+f.suffix+`","domain":"`+host("q1")+`","target_url":"http://app.internal.example"}`, http.StatusCreated)
	if n := onClient(t, host("q1")); n != 1 {
		t.Errorf("quick create: %d, want once", n)
	}

	// Bulk.
	save(t, "POST", "/api/v1/access/routes/bulk", `{"routes":[
		{"name":"b1-`+f.suffix+`","from_url":"https://`+host("b1")+`",`+target+`},
		{"name":"b2-`+f.suffix+`","from_url":"http://`+host("b2")+`",`+target+`},
		{"name":"b3-`+f.suffix+`","from_url":"",`+target+`}]}`, http.StatusOK)
	for _, want := range []string{host("b1"), host("b2")} {
		if n := onClient(t, want); n != 1 {
			t.Errorf("bulk: %s is on the client %d times, want once", want, n)
		}
	}
	if got := len(registered(t)) - before; got != 7 {
		t.Errorf("%d addresses were added, want 7: %v", got, registered(t))
	}

	// Nothing is added for a route that asks for no sign-in, a disabled route,
	// a path route on OpenIDX's own host, or a route that is refused.
	before = len(registered(t))
	anon := created(t, `{"name":"a1-`+f.suffix+`","from_url":"https://`+host("a1")+`","require_auth":false,`+target+`}`)
	save(t, "PUT", "/api/v1/access/routes/"+anon, `{"from_url":"https://`+host("a2")+`"}`, http.StatusOK)
	save(t, "POST", "/api/v1/access/services/quick-create",
		`{"name":"q2-`+f.suffix+`","domain":"`+host("q2")+`","require_auth":false,"target_url":"http://app.internal.example"}`, http.StatusCreated)
	created(t, `{"name":"d1-`+f.suffix+`","from_url":"https://`+host("d1")+`","enabled":false,`+target+`}`)
	var pathRoute string
	if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, 'https://openidx.example.test/reports', 'http://app.internal.example', true) RETURNING id::text`,
		f.orgA, "path-"+f.suffix).Scan(&pathRoute); err != nil {
		t.Fatal(err)
	}
	save(t, "PUT", "/api/v1/access/routes/"+pathRoute, `{"description":"edited"}`, http.StatusOK)
	for _, refused := range []string{
		`{"name":"r1","from_url":"https://openidx.example.test",` + target + `}`,
		`{"name":"r2","from_url":"https://reports",` + target + `}`,
	} {
		if code, answer := e.do(admin, "POST", "/api/v1/access/routes", refused); code != http.StatusBadRequest {
			t.Errorf("%s: %d %q, want 400", refused, code, answer)
		}
	}
	if code, _ := e.do(admin, "POST", "/api/v1/access/routes/bulk",
		`{"routes":[{"name":"r3","from_url":"https://`+host("r3")+`",`+target+`},{"name":"r4","from_url":"https://reports",`+target+`}]}`); code != http.StatusBadRequest {
		t.Errorf("bulk with a refused address: %d, want 400", code)
	}
	if got := len(registered(t)) - before; got != 0 {
		t.Errorf("%d addresses were added, want none: %v", got, registered(t))
	}

	// A host that cannot be written into the client is not, and the save stands
	// and says so.
	code, answer := e.do(admin, "POST", "/api/v1/access/routes",
		`{"name":"w1-`+f.suffix+`","from_url":"https://*.wild-`+f.suffix+`.example.test",`+target+`}`)
	if code != http.StatusCreated || !strings.Contains(answer, "warning") {
		t.Errorf("a host that cannot be registered: %d %q, want 201 with a warning", code, answer)
	}
	if got := len(registered(t)) - before; got != 0 {
		t.Errorf("a wildcard was added: %v", registered(t))
	}
}
