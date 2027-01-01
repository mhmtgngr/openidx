package access

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
	"github.com/openidx/openidx/internal/risk"
)

// geoStub answers with the country set, or 429 when it is empty.
type geoStub struct {
	*httptest.Server
	asked   atomic.Int32
	country atomic.Value
}

func newGeoStub(t *testing.T, country string) *geoStub {
	g := &geoStub{}
	g.country.Store(country)
	g.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.asked.Add(1)
		cc := g.country.Load().(string)
		if cc == "" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		time.Sleep(50 * time.Millisecond) // long enough for a burst to pile up
		_, _ = w.Write([]byte(`{"country_code":"` + cc + `"}`))
	}))
	t.Cleanup(g.Close)
	return g
}

func geoTestDB(t *testing.T) (*database.PostgresDB, context.Context) {
	db, cleanup := setupTestDB(t)
	t.Cleanup(cleanup)
	ctx := orgctx.WithBypassRLS(context.Background())
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `DELETE FROM ip_geolocation_cache`); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}

// A burst from one address is one call, and a failure never takes back a
// country already read, however old it is.
func TestALocationFailureDoesNotForgetTheCountry(t *testing.T) {
	db, ctx := geoTestDB(t)
	geo := newGeoStub(t, "DE")
	s := &Service{db: db, logger: zap.NewNop(), config: &config.Config{GeoIPServiceURL: geo.URL}}
	burst := func() {
		t.Helper()
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if country, _ := s.lookupIPGeo(ctx, "192.0.2.1"); country != "DE" {
					t.Errorf("country %q, want DE", country)
				}
			}()
		}
		wg.Wait()
	}
	burst()
	if got := geo.asked.Load(); got != 1 {
		t.Errorf("a burst asked the service %d times, want 1", got)
	}

	geo.country.Store("")
	if _, err := db.Pool.Exec(ctx, `UPDATE ip_geolocation_cache SET cached_at = NOW() - INTERVAL '3 days'`); err != nil {
		t.Fatal(err)
	}
	burst()
	burst()
	if got := geo.asked.Load(); got != 2 {
		t.Errorf("the service was asked %d times, want 2: once more, then the failure is remembered", got)
	}
}

// After failures in a row the service is left alone for a while, and a slow
// one is not waited on for long.
func TestTheLocationServiceBreakerAndTimeout(t *testing.T) {
	db, ctx := geoTestDB(t)
	geo := newGeoStub(t, "")
	s := &Service{db: db, logger: zap.NewNop(), config: &config.Config{GeoIPServiceURL: geo.URL}}
	for i := range 12 {
		s.lookupIPGeo(ctx, fmt.Sprintf("203.0.113.%d", i+1))
	}
	if got := geo.asked.Load(); got != geoBreakerFailures {
		t.Errorf("the failing service was asked %d times, want %d", got, geoBreakerFailures)
	}
	// It is asked again after the pause.
	geo.country.Store("TR")
	s.geo.openUntil = time.Now().Add(-time.Second)
	if country, _ := s.lookupIPGeo(ctx, "203.0.113.50"); country != "TR" {
		t.Errorf("country %q after the pause, want TR", country)
	}

	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hang.Close()
	defer close(release)
	s = &Service{db: db, logger: zap.NewNop(), config: &config.Config{GeoIPServiceURL: hang.URL}}
	start := time.Now()
	s.lookupIPGeo(ctx, "203.0.113.99")
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("a hanging service held the request %s", d)
	}
}

// The country is asked for only where something reads it; an allow list
// refuses an unknown one on the live path, and continuous verification keeps
// the session.
func TestAnUnknownCountryAtTheEnforcementPoints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, ctx := geoTestDB(t)
	geo := newGeoStub(t, "")
	mini := miniredis.RunT(t)
	rc := goredis.NewClient(&goredis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	newSvc := func(url string) *Service {
		return &Service{db: db, redis: &database.RedisClient{Client: rc}, logger: zap.NewNop(),
			config: &config.Config{AccessAssignmentEnforce: true, GeoIPServiceURL: url}, auditService: NewUnifiedAuditService(db, zap.NewNop())}
	}

	const org = "00000000-0000-0000-0000-000000000010"
	suffix := fmt.Sprint(time.Now().UnixNano())
	var userID string
	q := func(dst *string, sql string, args ...interface{}) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, sql, args...).Scan(dst); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec := func(sql string, args ...interface{}) {
		t.Helper()
		if _, err := db.Pool.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	q(&userID, `INSERT INTO users (org_id, username, email, enabled) VALUES ($1::uuid, $2, $3, true) RETURNING id::text`,
		org, "geo-"+suffix, "geo-"+suffix+"@example.test")

	// route makes a route, its application when countries says so, and asks
	// the proxy for it from 192.0.2.1.
	route := func(name, routeCountries, policy, appCountries string) (routeID string, get func(url string) (int, string)) {
		t.Helper()
		host := name + "-" + suffix + ".example.test"
		upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		t.Cleanup(upstream.Close)
		q(&routeID, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, allowed_countries, inline_policy, reverify_interval)
			VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6, 60) RETURNING id::text`,
			org, name+"-"+suffix, "https://"+host, upstream.URL, routeCountries, policy)
		if appCountries != "" {
			var appID string
			q(&appID, `INSERT INTO applications (org_id, client_id, name, type, route_id) VALUES ($1::uuid, $2, $2, 'web', $3::uuid) RETURNING id::text`,
				org, name+"-"+suffix, routeID)
			exec(`INSERT INTO user_application_assignments (user_id, application_id, org_id) VALUES ($1::uuid, $2::uuid, $3::uuid)`, userID, appID, org)
			exec(`INSERT INTO resource_conditions (application_id, org_id, allowed_countries) VALUES ($1::uuid, $2::uuid, $3::text[])`, appID, org, appCountries)
		}
		token := name + "-" + suffix
		blob := fmt.Sprintf(`{"id":%q,"user_id":%q,"roles":[],"host":%q,"org_id":%q,"expires":%d,"last_active":%d}`,
			token, userID, host, org, time.Now().Add(time.Hour).Unix(), time.Now().Unix())
		if err := rc.Set(ctx, "proxy_session:"+hashToken(token), blob, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
		return routeID, func(url string) (int, string) {
			router := gin.New()
			router.NoRoute(newSvc(url).handleProxy)
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = host
			req.AddCookie(&http.Cookie{Name: "_openidx_proxy_session", Value: token})
			w := &closeNotifyRecorder{httptest.NewRecorder()}
			router.ServeHTTP(w, req)
			return w.Code, w.Body.String()
		}
	}

	_, plain := route("plain", "[]", "", "")
	if code, body := plain(geo.URL); code != http.StatusOK {
		t.Fatalf("a route with no country condition: %d %s", code, body)
	}
	if got := geo.asked.Load(); got != 0 {
		t.Errorf("the service was asked %d times for a route that reads no country", got)
	}

	fencedID, fenced := route("fenced", `["TR"]`, "", "")
	_, byApp := route("byapp", "[]", "", "{TR}")
	for name, c := range map[string]struct {
		get    func(string) (int, string)
		reason string
	}{"route": {fenced, "country of this address could not be determined"}, "application": {byApp, "country_unknown"}} {
		exec(`DELETE FROM ip_geolocation_cache`)
		geo.country.Store("")
		if code, body := c.get(geo.URL); code != http.StatusForbidden || !strings.Contains(body, c.reason) {
			t.Errorf("%s list, unknown country: %d %s", name, code, body)
		}
		// Without a location service nothing changes.
		exec(`DELETE FROM ip_geolocation_cache`)
		if code, body := c.get(""); code != http.StatusOK {
			t.Errorf("%s list, no location service: %d %s", name, code, body)
		}
		geo.country.Store("TR")
		if code, body := c.get(geo.URL); code != http.StatusOK {
			t.Errorf("%s list, allowed country: %d %s", name, code, body)
		}
	}

	// Continuous verification: unknown keeps the session, a country outside the
	// list ends it.
	policyID, _ := route("ruled", "[]", `geo.country in ["TR"]`, "")
	var sessions []string
	for i, routeID := range []string{fencedID, policyID} {
		var id string
		q(&id, `INSERT INTO proxy_sessions (user_id, route_id, session_token, ip_address, user_agent, expires_at, org_id)
			VALUES ($1::uuid, $2::uuid, $3, '192.0.2.77', '', NOW() + INTERVAL '1 hour', $4::uuid) RETURNING id::text`,
			userID, routeID, fmt.Sprintf("cv-%d-%s", i, suffix), org)
		sessions = append(sessions, id)
	}
	verify := func(want bool) {
		t.Helper()
		exec(`UPDATE proxy_sessions SET last_verified_at = NULL`)
		exec(`DELETE FROM ip_geolocation_cache`)
		NewContinuousVerifier(newSvc(geo.URL), time.Minute, zap.NewNop()).verifyActiveSessions(ctx)
		for _, id := range sessions {
			var revoked bool
			if err := db.Pool.QueryRow(ctx, `SELECT revoked FROM proxy_sessions WHERE id = $1::uuid`, id).Scan(&revoked); err != nil {
				t.Fatal(err)
			}
			if revoked != want {
				t.Errorf("session %s revoked=%v, want %v", id, revoked, want)
			}
		}
	}
	geo.country.Store("")
	verify(false)
	geo.country.Store("DE")
	verify(true)

	// A rule that is false whatever the country is ends the session while the
	// service is failing; one that depends on the country does not.
	mixedID, _ := route("mixed", "[]", `device.trusted == true and geo.country in ["TR"]`, "")
	exec(`INSERT INTO known_devices (org_id, user_id, fingerprint, trusted) VALUES ($1::uuid, $2::uuid, $3, true)`,
		org, userID, risk.ComputeDeviceFingerprint("198.51.100.79", ""))
	sessions = nil
	for _, ip := range []string{"192.0.2.78", "198.51.100.79"} {
		var id string
		q(&id, `INSERT INTO proxy_sessions (user_id, route_id, session_token, ip_address, user_agent, expires_at, org_id)
			VALUES ($1::uuid, $2::uuid, $3, $4, '', NOW() + INTERVAL '1 hour', $5::uuid) RETURNING id::text`,
			userID, mixedID, "cv-"+ip+"-"+suffix, ip, org)
		sessions = append(sessions, id)
	}
	geo.country.Store("")
	exec(`DELETE FROM ip_geolocation_cache`)
	NewContinuousVerifier(newSvc(geo.URL), time.Minute, zap.NewNop()).verifyActiveSessions(ctx)
	for i, want := range []bool{true, false} {
		var revoked bool
		if err := db.Pool.QueryRow(ctx, `SELECT revoked FROM proxy_sessions WHERE id = $1::uuid`, sessions[i]).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		if revoked != want {
			t.Errorf("mixed rule, trusted=%v: revoked=%v, want %v", i == 1, revoked, want)
		}
	}
}

// An address the service has no record of is not a sign that it is unhealthy.
func TestAnAddressNotFoundDoesNotOpenTheBreaker(t *testing.T) {
	db, ctx := geoTestDB(t)
	geo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/203.0.113.50":
			_, _ = w.Write([]byte(`{"country_code":"TR"}`))
		case strings.HasSuffix(r.URL.Path, "1"):
			w.WriteHeader(http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer geo.Close()
	s := &Service{db: db, logger: zap.NewNop(), config: &config.Config{GeoIPServiceURL: geo.URL}}
	for i := range 2 * geoBreakerFailures {
		s.lookupIPGeo(ctx, fmt.Sprintf("203.0.113.%d", i+1))
	}
	if country, _ := s.lookupIPGeo(ctx, "203.0.113.50"); country != "TR" {
		t.Errorf("country %q after addresses not found, want TR", country)
	}
}

type closeNotifyRecorder struct{ *httptest.ResponseRecorder }

func (*closeNotifyRecorder) CloseNotify() <-chan bool { return make(chan bool) }
