package access

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/migrations"
)

// The country condition is judged on what the location service answers, asked
// once per address; a private address is in no country and is not refused.
func TestTheCountryOfAnAddressIsLookedUpAndCached(t *testing.T) {
	db, cleanup := setupTestDB(t)
	defer cleanup()
	ctx := orgctx.WithBypassRLS(context.Background())
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := db.Pool.Exec(ctx, `DELETE FROM ip_geolocation_cache`); err != nil {
		t.Fatal(err)
	}

	var asked atomic.Int32
	geo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		switch r.URL.Path {
		case "/192.0.2.1":
			_, _ = w.Write([]byte(`{"country_code":"DE","city":"Berlin"}`))
		case "/192.0.2.2":
			_, _ = w.Write([]byte(`{"countryCode":"TR","country":"Turkey"}`))
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer geo.Close()
	s := &Service{db: db, logger: zap.NewNop(), config: &config.Config{GeoIPServiceURL: geo.URL + "/"}}
	route := &ProxyRoute{AllowedCountries: []string{"TR"}}
	admitted := func(ip string) bool {
		ac := &AccessContext{Route: route, ClientIP: ip, forRequest: true}
		s.locate(ctx, ac)
		return s.judgeRouteContext(ac, 0, true).Allowed
	}

	for range 2 {
		if admitted("192.0.2.1") {
			t.Error("an address outside the list was admitted")
		}
		if !admitted("192.0.2.2") {
			t.Error("an address in the list was refused")
		}
		// Unknown: the service fails, and an allow list fails closed.
		if admitted("192.0.2.3") {
			t.Error("an unreadable location was admitted")
		}
		for _, private := range []string{"10.0.0.7", "127.0.0.1", "::1", "not-an-address"} {
			if !admitted(private) {
				t.Errorf("%s was refused", private)
			}
		}
	}
	if got := asked.Load(); got != 3 {
		t.Errorf("the service was asked %d times, want 3", got)
	}

	// A failure is asked again after geoRetryAfter, not after a day.
	var fresh bool
	if err := db.Pool.QueryRow(ctx, `SELECT cached_at + INTERVAL '24 hours' <= NOW() + INTERVAL '61 seconds'
		FROM ip_geolocation_cache WHERE ip_address = '192.0.2.3'`).Scan(&fresh); err != nil || !fresh {
		t.Errorf("the failed lookup is kept too long: %v %v", fresh, err)
	}

	// A client that hangs up does not leave its address unknown.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := db.Pool.Exec(ctx, `DELETE FROM ip_geolocation_cache`); err != nil {
		t.Fatal(err)
	}
	s.lookupIPGeo(gone, "192.0.2.1")
	if country, _ := s.lookupIPGeo(ctx, "192.0.2.1"); country != "DE" {
		t.Errorf("country %q after a cancelled request, want DE", country)
	}
}

func TestSavingACountryConditionWithoutALocationServiceWarns(t *testing.T) {
	route := &ProxyRoute{RequireAuth: true, AllowedCountries: []string{"TR"}}
	if got := routeWarning("", route, ""); got == "" {
		t.Error("no warning without GEOIP_SERVICE_URL")
	}
	if got := routeWarning("", route, "http://geo.example.com"); got != "" {
		t.Errorf("unexpected warning %q", got)
	}
}
