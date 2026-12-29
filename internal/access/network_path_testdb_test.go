package access

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// pathController stands in for the controller's management API: what it knows
// is set by each case. Anything but a GET fails the test, since the trace is
// read-only.
type pathController struct {
	mu sync.Mutex

	serviceName   string
	identity      string // the identity's JSON, "" for no such identity
	dialAllowed   bool
	routersOnline []bool // the routers identity and service share
	posture       bool
	terminators   []string // "router id" or "router id:precedence"
	proxy         bool     // the access service's identity exists
	reads         int
	broken        string // a path fragment that answers 500
}

func (f *pathController) set(change func(*pathController)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

func (f *pathController) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Method != http.MethodGet {
			t.Errorf("the path trace wrote to the controller: %s %s", r.Method, r.URL.Path)
		}
		f.reads++
		p := strings.TrimPrefix(r.URL.Path, "/edge/management/v1/")
		if f.broken != "" && strings.Contains(p, f.broken) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		list := func(items []string) {
			fmt.Fprintf(w, `{"data":[%s],"meta":{"pagination":{"limit":500,"offset":0,"totalCount":%d}}}`,
				strings.Join(items, ","), len(items))
		}
		var routers []string
		for i, online := range f.routersOnline {
			routers = append(routers, fmt.Sprintf(`{"id":"r%d","name":"router-%d","isOnline":%t}`, i, i, online))
		}
		var ts []string
		for _, term := range f.terminators {
			router, precedence, _ := strings.Cut(term, ":")
			ts = append(ts, fmt.Sprintf(`{"routerId":%q,"serviceId":"svc1","precedence":%q}`, router, precedence))
		}
		switch {
		case p == "version":
			_, _ = w.Write([]byte(`{"data":{"version":"v1.6.12"}}`))
		case p == "services" && r.URL.Query().Get("filter") == "":
			list([]string{fmt.Sprintf(`{"id":"svc1","name":%q}`, f.serviceName)})
		case p == "identities" && f.proxy:
			_, _ = w.Write([]byte(`{"data":[{"id":"zproxy","name":"access-proxy"}]}`))
		case p == "identities":
			_, _ = w.Write([]byte(`{"data":[]}`))
		case p == "identities/zproxy":
			_, _ = w.Write([]byte(`{"data":` + pathEnrolled + `}`))
		case p == "identities/zproxy/policy-advice/svc1":
			_, _ = fmt.Fprintf(w, `{"data":{"isDialAllowed":true,"commonRouters":[%s]}}`, strings.Join(routers, ","))
		case p == "services":
			if strings.Contains(r.URL.Query().Get("filter"), strconv.Quote(f.serviceName)) {
				_, _ = fmt.Fprintf(w, `{"data":[{"id":"svc1","name":%q}]}`, f.serviceName)
				return
			}
			_, _ = w.Write([]byte(`{"data":[]}`))
		case p == "identities/zid":
			if f.identity == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(`{"data":` + f.identity + `}`))
		case p == "identities/zid/policy-advice/svc1":
			_, _ = fmt.Fprintf(w, `{"data":{"isDialAllowed":%t,"commonRouters":[%s]}}`, f.dialAllowed, strings.Join(routers, ","))
		case p == "services/svc1/service-policies":
			checks := "null"
			if f.posture {
				checks = `["#managed"]`
			}
			list([]string{`{"type":"Dial","postureCheckRoles":` + checks + `}`})
		case p == "services/svc1/terminators", p == "terminators":
			list(ts)
		case p == "edge-routers", p == "services/svc1/edge-routers":
			list(routers)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

const pathEnrolled = `{"authenticators":{"cert":{}},"enrollment":{},"hasEdgeRouterConnection":true}`

func TestNetworkPathHopByHop(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		t.SkipNow()
	}
	t.Cleanup(cleanup)
	ctx := context.Background()
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate to latest: %v", err)
	}
	bypass := orgctx.WithBypassRLS(ctx)
	const org = "00000000-0000-0000-0000-000000000010"
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	scalar := func(q string, args ...interface{}) string {
		t.Helper()
		var v string
		if err := db.Pool.QueryRow(bypass, q, args...).Scan(&v); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
		return v
	}
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := db.Pool.Exec(bypass, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}

	other := scalar(`INSERT INTO organizations (name, slug) VALUES ($1::text, $1::text) RETURNING id::text`, "np-other-"+suffix)
	user := scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		org, "np-user-"+suffix)
	stranger := scalar(`INSERT INTO users (org_id, username, email) VALUES ($1, $2::text, $2::text || '@example.test') RETURNING id::text`,
		other, "np-stranger-"+suffix)
	app := scalar(`INSERT INTO applications (client_id, name, type, kind, enabled, org_id)
		VALUES ($1, 'Finance share', 'web', 'network', true, $2) RETURNING id::text`, "np-app-"+suffix, org)
	offOverlay := scalar(`INSERT INTO applications (client_id, name, type, enabled, org_id)
		VALUES ($1, 'Plain web', 'web', true, $2) RETURNING id::text`, "np-plain-"+suffix, org)
	foreignApp := scalar(`INSERT INTO applications (client_id, name, type, kind, enabled, org_id)
		VALUES ($1, 'Theirs', 'web', 'network', true, $2) RETURNING id::text`, "np-theirs-"+suffix, other)
	agent, foreignAgent := "np-agent-"+suffix, "np-foreign-"+suffix
	for _, a := range [][2]string{{agent, org}, {foreignAgent, other}} {
		exec(`INSERT INTO enrolled_agents (agent_id, device_id, status, auth_token_hash, ziti_identity_id, org_id)
			VALUES ($1, $1, 'active', 'x', 'zid', $2)`, a[0], a[1])
	}

	controller := &pathController{serviceName: networkServiceName(app)}
	healthy := func() {
		controller.set(func(f *pathController) {
			f.identity, f.dialAllowed, f.routersOnline, f.posture, f.terminators, f.broken =
				pathEnrolled, true, []bool{true, true}, false, []string{"r0", "r1"}, ""
			f.serviceName, f.proxy = networkServiceName(app), true
		})
		exec(`UPDATE enrolled_agents SET status = 'active', tunnel_status = NULL, tunnel_last_seen = NULL WHERE agent_id = $1`, agent)
	}
	srv := controller.serve(t)
	svc := &Service{db: db, logger: zap.NewNop(), config: &config.Config{}}
	svc.SetZitiManager(&ZitiManager{
		logger: zap.NewNop(), db: db, cfg: &config.Config{ZitiCtrlURL: srv.URL},
		mgmtToken: "t", mgmtClient: srv.Client(),
	})

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: org}))
	})
	r.GET("/network-path", svc.handleNetworkPath)
	r.GET("/network-path/router-coverage", svc.handleRouterCoverage)

	type answer struct {
		Hops         []pathHop   `json:"hops"`
		FirstFailing string      `json:"first_failing"`
		Subject      pathSubject `json:"subject"`
	}
	get := func(query string, want int) answer {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/network-path?"+query, nil))
		if w.Code != want {
			t.Fatalf("GET ?%s = %d, want %d: %s", query, w.Code, want, w.Body.String())
		}
		var a answer
		_ = json.Unmarshal(w.Body.Bytes(), &a)
		return a
	}
	codes := func(a answer) map[string]string {
		m := map[string]string{}
		for _, h := range a.Hops {
			m[h.ID] = h.Status + ":" + h.Code
		}
		return m
	}
	query := "app=" + app + "&device=" + agent

	for _, tc := range []struct {
		name    string
		breakIt func()
		hop     string
		want    string
		first   string
	}{
		{"every hop in place", func() {}, pathHopPolicy, "ok:dial_allowed", ""},
		{"a revoked device", func() { exec(`UPDATE enrolled_agents SET status = 'revoked' WHERE agent_id = $1`, agent) },
			pathHopIdentity, "fail:device_not_active", pathHopIdentity},
		{"an identity the controller lost", func() { controller.set(func(f *pathController) { f.identity = "" }) },
			pathHopIdentity, "fail:identity_missing", pathHopIdentity},
		{"an identity never enrolled", func() {
			controller.set(func(f *pathController) { f.identity = `{"authenticators":{},"enrollment":{"ott":{}}}` })
		}, pathHopIdentity, "fail:identity_not_enrolled", pathHopIdentity},
		{"no router online", func() { controller.set(func(f *pathController) { f.routersOnline = []bool{false} }) },
			pathHopRouter, "fail:routers_offline", pathHopRouter},
		{"no shared router", func() { controller.set(func(f *pathController) { f.routersOnline = nil }) },
			pathHopRouter, "fail:no_common_router", pathHopRouter},
		{"a device connected to no router", func() {
			controller.set(func(f *pathController) {
				f.identity = `{"authenticators":{"cert":{}},"hasEdgeRouterConnection":false}`
			})
		}, pathHopRouter, "unknown:identity_not_connected", ""},
		{"no grant", func() { controller.set(func(f *pathController) { f.dialAllowed = false }) },
			pathHopPolicy, "fail:dial_not_allowed", pathHopPolicy},
		{"a posture check still to be judged", func() { controller.set(func(f *pathController) { f.posture = true }) },
			pathHopPolicy, "unknown:posture_judged_at_dial", ""},
		{"nothing serving", func() { controller.set(func(f *pathController) { f.terminators = nil }) },
			pathHopTerminator, "fail:no_terminator", pathHopTerminator},
		{"a health check failed", func() { controller.set(func(f *pathController) { f.terminators = []string{"r0:failed"} }) },
			pathHopTerminator, "fail:terminator_unhealthy", pathHopTerminator},
		{"hosted by an offline router", func() {
			controller.set(func(f *pathController) { f.routersOnline, f.terminators = []bool{true, false}, []string{"r1"} })
		}, pathHopTerminator, "fail:terminator_router_offline", pathHopTerminator},
		{"a terminator list that cannot be read", func() { controller.set(func(f *pathController) { f.broken = "terminators" }) },
			pathHopTerminator, "unknown:controller_read_failed", ""},
		{"advice that cannot be read", func() { controller.set(func(f *pathController) { f.broken = "policy-advice" }) },
			pathHopPolicy, "unknown:policy_not_checked", ""},
		{"the device reports failed dials", func() {
			exec(`UPDATE enrolled_agents SET tunnel_status = $2::jsonb, tunnel_last_seen = NOW() WHERE agent_id = $1`,
				agent, fmt.Sprintf(`{"state":"up","services":[{"name":%q,"dial_failures":3}]}`, networkServiceName(app)))
		}, pathHopTarget, "fail:device_reports_dial_failures", pathHopTarget},
		{"an old report of failed dials", func() {
			exec(`UPDATE enrolled_agents SET tunnel_status = $2::jsonb, tunnel_last_seen = NOW() - interval '1 day' WHERE agent_id = $1`,
				agent, fmt.Sprintf(`{"state":"up","services":[{"name":%q,"dial_failures":3}]}`, networkServiceName(app)))
		}, pathHopTarget, "unknown:target_not_observable", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			healthy()
			tc.breakIt()
			a := get(query, http.StatusOK)
			if len(a.Hops) != 7 {
				t.Fatalf("hops = %d, want 7", len(a.Hops))
			}
			if got := codes(a)[tc.hop]; got != tc.want {
				t.Errorf("%s = %q, want %q", tc.hop, got, tc.want)
			}
			if a.FirstFailing != tc.first {
				t.Errorf("first_failing = %q, want %q", a.FirstFailing, tc.first)
			}
		})
	}

	healthy()
	if got := codes(get("app="+offOverlay+"&device="+agent, http.StatusOK)); got[pathHopService] != "fail:app_not_on_overlay" ||
		got[pathHopPolicy] != "unknown:policy_not_checked" {
		t.Errorf("an application off the overlay: %v", got)
	}

	// A person reaches a network resource from one of their devices, never with
	// the identity they use in a browser.
	exec(`INSERT INTO ziti_identities (ziti_id, name, user_id, org_id, enrolled) VALUES ($1, $1, $2, $3, true)`, "own-"+suffix, user, org)
	if got := codes(get("app="+app+"&user="+user, http.StatusOK))[pathHopIdentity]; got != "fail:no_device" {
		t.Errorf("a person with no device: %q", got)
	}
	exec(`UPDATE enrolled_agents SET enrolled_by_user_id = $2, hostname = 'laptop-7' WHERE agent_id = $1`, agent, user)
	exec(`INSERT INTO enrolled_agents (agent_id, device_id, status, auth_token_hash, org_id, enrolled_by_user_id, last_report_at)
		VALUES ($1, $1, 'revoked', 'x', $2, $3, NOW())`, "np-old-"+suffix, org, user)
	a := get("app="+app+"&user="+user, http.StatusOK)
	if a.Subject.Via != pathViaDevice || a.Subject.ViaName != "laptop-7" || codes(a)[pathHopPolicy] != "ok:dial_allowed" {
		t.Errorf("a person through their device: %+v %v", a.Subject, codes(a))
	}
	exec(`UPDATE users SET enabled = false WHERE id = $1`, user)
	if got := codes(get("app="+app+"&user="+user, http.StatusOK))[pathHopIdentity]; got != "fail:user_disabled" {
		t.Errorf("a disabled person with a working device: %q", got)
	}
	exec(`UPDATE users SET enabled = true WHERE id = $1`, user)

	// A web application the access service hosts is dialed by the access
	// service, and its rules wait for the request.
	webService := "np-web-" + suffix
	route := scalar(`INSERT INTO proxy_routes (name, from_url, to_url, enabled, ziti_enabled, ziti_service_name, org_id)
		VALUES ($1::text, 'https://' || $1::text || '.example.test', 'http://10.0.0.9:8080', true, true, $1::text, $2) RETURNING id::text`, webService, org)
	web := scalar(`INSERT INTO applications (client_id, name, type, enabled, org_id, route_id)
		VALUES ($1::text, 'Web', 'web', true, $2, $3) RETURNING id::text`, webService, org, route)
	controller.set(func(f *pathController) { f.serviceName = webService })
	webQuery := "app=" + web + "&user=" + user
	a = get(webQuery, http.StatusOK)
	if a.Subject.Via != pathViaProxy || codes(a)[pathHopIdentity] != "ok:identity_valid" || codes(a)[pathHopPolicy] != "unknown:judged_at_connect" {
		t.Errorf("a person to a web application: %+v %v", a.Subject, codes(a))
	}
	controller.set(func(f *pathController) { f.proxy = false })
	if got := codes(get(webQuery, http.StatusOK))[pathHopIdentity]; got != "fail:proxy_identity_missing" {
		t.Errorf("without the access service's identity: %q", got)
	}
	// Where assignment binds, an unassigned person is refused and an assigned
	// one is not; a condition on the situation is still open.
	controller.set(func(f *pathController) { f.proxy = true })
	exec(`UPDATE proxy_routes SET requires_application = true WHERE id = $1`, route)
	if got := codes(get(webQuery, http.StatusOK))[pathHopPolicy]; got != "fail:not_assigned" {
		t.Errorf("an unassigned person: %q", got)
	}
	exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`, user, web, org)
	if got := codes(get(webQuery, http.StatusOK))[pathHopPolicy]; got != "ok:dial_allowed" {
		t.Errorf("an assigned person: %q", got)
	}
	exec(`INSERT INTO resource_conditions (application_id, org_id, require_device_trust) VALUES ($1, $2, true)`, web, org)
	if got := codes(get(webQuery, http.StatusOK))[pathHopPolicy]; got != "unknown:judged_at_connect" {
		t.Errorf("an assigned person under a condition: %q", got)
	}
	// An external person whose vendor needs an engagement, assigned but with none
	// running.
	vendor := scalar(`INSERT INTO vendor_organizations (org_id, name, require_engagement) VALUES ($1, $2, true) RETURNING id::text`, org, "np-vendor-"+suffix)
	external := scalar(`INSERT INTO users (org_id, username, email, user_type, vendor_org_id, sponsor_user_id, account_expires_at)
		VALUES ($1, $2::text, $2::text || '@supplier.example.test', 'external', $3, $4, NOW() + interval '30 days') RETURNING id::text`,
		org, "np-external-"+suffix, vendor, user)
	exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1, $2, $3)`, external, web, org)
	if got := codes(get("app="+web+"&user="+external, http.StatusOK))[pathHopPolicy]; got != "fail:no_engagement" {
		t.Errorf("an external person outside an engagement: %q", got)
	}
	// Opened in the browser over the overlay, the person dials as themselves.
	exec(`UPDATE proxy_routes SET browzer_enabled = true WHERE id = $1`, route)
	if a = get(webQuery, http.StatusOK); a.Subject.Via != "" || codes(a)[pathHopIdentity] != "fail:identity_missing" {
		t.Errorf("a person over BrowZer: %+v %v", a.Subject, codes(a))
	}
	healthy()

	// Another organization's application, device and person are not there.
	get("app="+foreignApp+"&device="+agent, http.StatusNotFound)
	get("app="+app+"&device="+foreignAgent, http.StatusNotFound)
	get("app="+app+"&user="+stranger, http.StatusNotFound)
	get("app="+app, http.StatusBadRequest)
	get("app="+app+"&device="+agent+"&user="+user, http.StatusBadRequest)

	coverage := func() (apps []routerCoverage, unchecked int) {
		t.Helper()
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/network-path/router-coverage", nil))
		var a struct {
			Applications []routerCoverage `json:"applications"`
			Unchecked    int              `json:"unchecked"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &a) != nil {
			t.Fatalf("router coverage = %d: %s", w.Code, w.Body.String())
		}
		for _, c := range a.Applications {
			if c.ApplicationID == foreignApp {
				t.Errorf("router coverage names another organization's application")
			}
			if c.ApplicationID == app {
				apps = append(apps, c)
			}
		}
		return apps, a.Unchecked
	}
	healthy()
	if apps, _ := coverage(); len(apps) != 0 {
		t.Errorf("two online routers: warned %v", apps)
	}
	// Two routers online, one of them in the application's network.
	controller.set(func(f *pathController) { f.terminators = []string{"r0"} })
	if apps, _ := coverage(); len(apps) != 1 || apps[0].RoutersOnline != 1 {
		t.Errorf("hosted by one router of two: %v", apps)
	}
	controller.set(func(f *pathController) { f.terminators = nil })
	if apps, _ := coverage(); len(apps) != 1 || apps[0].RoutersOnline != 0 {
		t.Errorf("hosted by none: %v", apps)
	}
	healthy()
	controller.set(func(f *pathController) { f.routersOnline = []bool{true, false} })
	if apps, _ := coverage(); len(apps) != 1 || apps[0].RoutersOnline != 1 {
		t.Errorf("one online router: %v", apps)
	}
	controller.set(func(f *pathController) { f.broken = "edge-routers" })
	if _, unchecked := coverage(); unchecked == 0 {
		t.Errorf("unreadable routers were not counted as unchecked")
	}
	// A controller that fails is asked once, not once per application.
	controller.set(func(f *pathController) { f.broken, f.reads = "services", 0 })
	if apps, unchecked := coverage(); len(apps) != 0 || unchecked < 2 {
		t.Errorf("a controller that does not answer: warned %v, unchecked %d", apps, unchecked)
	}
	controller.set(func(f *pathController) {
		if f.reads != 1 {
			t.Errorf("a failing controller was asked %d times", f.reads)
		}
	})
}

// The two routes are an administrator's, through the router the service mounts.
func TestNetworkPathNeedsAnAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	paths := []string{
		"/api/v1/access/network-path?app=00000000-0000-0000-0000-000000000001&device=none",
		"/api/v1/access/network-path/router-coverage",
	}
	for _, role := range []string{"user", "operator"} {
		key := e.caller(f.operatorA, f.orgA, role)
		for _, path := range paths {
			if code, body := e.do(key, http.MethodGet, path, ""); code != http.StatusForbidden {
				t.Errorf("GET %s as %s: %d %s, want 403", path, role, code, body)
			}
		}
	}
	admin := e.caller(f.adminA, f.orgA, "admin")
	for i, want := range []int{http.StatusNotFound, http.StatusOK} {
		if code, body := e.do(admin, http.MethodGet, paths[i], ""); code != want {
			t.Errorf("GET %s as an admin: %d %s, want %d", paths[i], code, body, want)
		}
	}
}
