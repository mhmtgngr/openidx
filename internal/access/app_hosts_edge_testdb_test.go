package access

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
)

type recordingAPISIX struct {
	put map[string]map[string]interface{}
}

func (r *recordingAPISIX) PutRoute(_ context.Context, name string, body []byte) error {
	var v map[string]interface{}
	if err := json.Unmarshal(body, &v); err != nil {
		return err
	}
	r.put[name] = v
	return nil
}
func (r *recordingAPISIX) DeleteRoute(context.Context, string) error { return nil }
func (r *recordingAPISIX) ListRouteNames(context.Context) ([]string, error) {
	return nil, nil
}

// On the APISIX edge an application's host is routed to the access service,
// which is where its sign-in and rules are. Nothing rendered such a route, so
// a published application's host reached the access service only where an
// operator had written the edge route by hand.
func TestApplicationHostsAreRoutedToTheAccessServiceAtTheEdge(t *testing.T) {
	f := newAdminGateFixture(t)
	insert := func(name, host string, extra string) string {
		id := f.oneValue(t, `INSERT INTO proxy_routes (org_id, name, from_url, to_url) VALUES ($1::uuid, $2, $3, 'http://app.internal:8080') RETURNING id::text`,
			f.orgA, name+"-"+f.suffix, "https://"+host)
		if extra != "" {
			if _, err := f.db.Pool.Exec(f.ctx, `UPDATE proxy_routes SET `+extra+` WHERE id = $1::uuid`, id); err != nil {
				t.Fatalf("seed %s: %v", name, err)
			}
		}
		return "oidx-route-" + id
	}
	host := func(n string) string { return n + "-" + f.suffix + ".example.test" }
	plain := insert("plain", host("plain"), "")
	public := insert("public", host("public"), "require_auth = false")
	refused := map[string]string{
		"a disabled route":   insert("off", host("off"), "enabled = false"),
		"a BrowZer route":    insert("browzer", host("browzer"), "browzer_enabled = true"),
		"the console's host": insert("console", host("console"), ""),
		"a wildcard host":    insert("wild", "*.example.test", ""),
		"a service name":     insert("svc", "access-service", ""),
	}
	cfg := &config.Config{PublicBaseURL: "https://" + host("console"), AccessProxyDomain: "access.example.test"}
	const decide = "http://access-service:8007/api/v1/access/auth/decide"

	render := func(opts apisixRouteOpts) map[string]map[string]interface{} {
		t.Helper()
		client := &recordingAPISIX{put: map[string]map[string]interface{}{}}
		tm := NewBrowZerTargetManager(f.db, zap.NewNop(), t.TempDir()+"/targets.json")
		if err := NewAPISIXReconciler(f.db, zap.NewNop(), client, tm, opts).Reconcile(context.Background()); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		return client.put
	}

	got := render(APISIXRouteOpts("", 0, nil, decide).ServingApplicationHosts(cfg))
	for _, name := range []string{plain, public} {
		obj := got[name]
		if obj == nil {
			t.Errorf("%s was not rendered", name)
			continue
		}
		b, _ := json.Marshal(obj)
		up, _ := obj["upstream"].(map[string]interface{})
		nodes, _ := up["nodes"].(map[string]interface{})
		if obj["uri"] != "/*" || obj["enable_websocket"] != true || up["pass_host"] != "pass" || nodes["access-service:8007"] == nil {
			t.Errorf("%s does not send the host to the access service: %s", name, b)
		}
		if _, ok := obj["plugins"].(map[string]interface{})["forward-auth"]; ok {
			t.Errorf("%s asks forward-auth about a request the access service judges itself: %s", name, b)
		}
	}
	for why, name := range refused {
		if got[name] != nil {
			t.Errorf("%s was rendered: %v", why, got[name])
		}
	}

	for why, opts := range map[string]apisixRouteOpts{
		"no address for the access service": APISIXRouteOpts("", 0, nil, "").ServingApplicationHosts(cfg),
		"not asked to":                      APISIXRouteOpts("", 0, nil, decide),
	} {
		if got := render(opts); got[plain] != nil {
			t.Errorf("with %s: %s was rendered", why, plain)
		}
	}
}

// The route API takes the preflight setting, and refuses one that could not
// mean what it says.
func TestTheRouteAPIHoldsAPreflightSettingToItsList(t *testing.T) {
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	admin := e.caller(f.adminA, f.orgA, "admin")
	host := "preflight-api-" + f.suffix + ".example.test"
	create := func(extra string) (int, string) {
		return e.do(admin, "POST", "/api/v1/access/routes",
			`{"name":"preflight-`+f.suffix+`","from_url":"https://`+host+`","to_url":"http://app.internal:8080"`+extra+`}`)
	}
	for _, bad := range []string{
		`,"cors_preflight_mode":"allow"`,
		`,"cors_preflight_mode":"proxy"`,
		`,"cors_preflight_mode":"proxy","cors_allowed_origins":["*"]`,
		`,"cors_preflight_mode":"forward","cors_allowed_origins":["https://*.example.test"]`,
		`,"cors_preflight_mode":"forward","cors_allowed_origins":["null"]`,
		`,"cors_preflight_mode":"forward","cors_allowed_origins":["https://a.example.test/path"]`,
	} {
		if code, body := create(bad); code != 400 {
			t.Errorf("create with %s: %d %s, want 400", bad, code, body)
		}
	}
	code, body := create("")
	if code != 201 {
		t.Fatalf("create: %d %s", code, body)
	}
	var made struct{ ID string }
	_ = json.Unmarshal([]byte(body), &made)
	mode := func() string {
		return f.oneValue(t, `SELECT cors_preflight_mode FROM proxy_routes WHERE id = $1::uuid`, made.ID)
	}
	if mode() != "refuse" {
		t.Errorf("a new route's mode is %q, want refuse", mode())
	}
	path := "/api/v1/access/routes/" + made.ID
	if code, body := e.do(admin, "PUT", path, `{"cors_preflight_mode":"forward"}`); code != 400 {
		t.Errorf("forward with no list: %d %s, want 400", code, body)
	}
	if code, body := e.do(admin, "PUT", path, `{"cors_preflight_mode":"forward","cors_allowed_origins":["https://portal.example.test"]}`); code != 200 {
		t.Fatalf("forward with a list: %d %s", code, body)
	}
	if code, body := e.do(admin, "PUT", path, `{"description":"changed"}`); code != 200 || mode() != "forward" {
		t.Errorf("an unrelated update: %d %s, mode %q", code, body, mode())
	}
	if code, body := e.do(admin, "GET", path, ""); code != 200 || !strings.Contains(body, `"cors_preflight_mode":"forward"`) {
		t.Errorf("get: %d %s", code, body)
	}
	if code, body := e.do(admin, "GET", "/api/v1/access/routes", ""); code != 200 || !strings.Contains(body, `"cors_preflight_mode":"forward"`) {
		t.Errorf("list: %d %s", code, body)
	}
	if code, body := e.do(admin, "PUT", path, `{"cors_allowed_origins":[]}`); code != 400 {
		t.Errorf("emptying the list under forward: %d %s, want 400", code, body)
	}
}

func (f *adminGateFixture) oneValue(t *testing.T, sql string, args ...interface{}) string {
	t.Helper()
	var v string
	if err := f.db.Pool.QueryRow(f.ctx, sql, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	return v
}
