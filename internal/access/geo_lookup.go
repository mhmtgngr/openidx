package access

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"

	"github.com/openidx/openidx/internal/accessdecision"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/netutil"
	"github.com/openidx/openidx/internal/common/orgctx"
)

const (
	// geoRetryAfter is how long a failed location lookup is remembered.
	geoRetryAfter = time.Minute
	// geoTimeout bounds one call: a request waits on it.
	geoTimeout = 2 * time.Second
	// After geoBreakerFailures failed calls in a row, whatever the address,
	// the service is not called for geoBreakerPause.
	geoBreakerFailures = 5
	geoBreakerPause    = 30 * time.Second
)

// geoLookups is what the lookups of one replica share.
type geoLookups struct {
	flight    singleflight.Group // one call per address at a time
	mu        sync.Mutex
	failures  int
	openUntil time.Time
}

func (g *geoLookups) open() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return time.Now().Before(g.openUntil)
}

func (g *geoLookups) report(answered bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if answered {
		g.failures = 0
		return
	}
	if g.failures++; g.failures >= geoBreakerFailures {
		g.openUntil = time.Now().Add(geoBreakerPause)
	}
}

// publicAddress reports whether ip is an address that is in a country: not a
// private, loopback, link-local or carrier-grade NAT one.
func publicAddress(ip string) bool {
	addr := net.ParseIP(ip)
	if addr == nil || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return false
	}
	v4 := addr.To4()
	return v4 == nil || v4[0] != 100 || v4[1]&0xc0 != 64 // 100.64.0.0/10
}

// locate puts the client's country on ac. Call it only where the country is
// read. GeoUnknown says that it should be known and is not, which an
// allowed_countries list refuses.
func (s *Service) locate(ctx context.Context, ac *AccessContext) {
	ac.GeoCountry, ac.GeoCity = s.lookupIPGeo(ctx, ac.ClientIP)
	ac.GeoUnknown = ac.GeoCountry == "" && s.config.GeoIPServiceURL != "" && publicAddress(ac.ClientIP)
}

// countryIsRead reports whether a decision on route reads the client's country:
// the route or its application lists allowed countries, or the inline policy
// reads geo.country. What cannot be read counts as yes.
func (s *Service) countryIsRead(ctx context.Context, route *ProxyRoute) bool {
	if len(route.AllowedCountries) > 0 || policyReadsCountry(route.InlinePolicy) {
		return true
	}
	appID, orgID, err := s.lookupRouteApp(ctx, route.ID)
	if err != nil {
		return true
	}
	if appID == "" {
		return false
	}
	if v, ok := s.appCountryCache.Load(appID); ok {
		if e, ok := v.(appCountryEntry); ok && time.Since(e.at) < groupCacheTTL {
			return e.lists
		}
	}
	res, err := accessdecision.LoadResource(orgctx.WithBypassRLS(ctx), s.db, appID, orgID)
	if err != nil {
		s.logger.Warn("could not read the application's conditions; the country is looked up",
			zap.String("application_id", appID), zap.Error(err))
		return true
	}
	lists := len(res.Conditions.AllowedCountries) > 0
	s.appCountryCache.Store(appID, appCountryEntry{lists: lists, at: time.Now()})
	return lists
}

type appCountryEntry struct {
	lists bool
	at    time.Time
}

// policyReadsCountry reports whether the inline policy reads geo.country. One
// that does not parse is refused whatever the country is.
func policyReadsCountry(policy string) bool {
	if policy == "" {
		return false
	}
	node, err := ParsePolicy(policy)
	return err == nil && nodeReadsCountry(node)
}

func nodeReadsCountry(n PolicyNode) bool {
	switch v := n.(type) {
	case *andNode:
		return nodeReadsCountry(v.left) || nodeReadsCountry(v.right)
	case *orNode:
		return nodeReadsCountry(v.left) || nodeReadsCountry(v.right)
	case *notNode:
		return nodeReadsCountry(v.child)
	case *comparisonNode:
		return v.variable == "geo.country"
	}
	return false
}

// lookupIPGeo returns the country code and city for a public IP address, from
// the cache or else from the operator's location service (GEOIP_SERVICE_URL).
// When the service does not answer, the last country read for the address is
// returned however old it is; an empty country is an unknown one.
func (s *Service) lookupIPGeo(ctx context.Context, ip string) (country, city string) {
	if !publicAddress(ip) {
		return "", ""
	}
	if country, city, ok := s.cachedGeo(ctx, ip, true); ok {
		return country, city
	}
	if s.config.GeoIPServiceURL == "" {
		return "", ""
	}
	// Not the request's own context: others wait on this call, and a client
	// that hangs up mid-lookup must not get its address cached as unknown.
	ctx = context.WithoutCancel(ctx)
	v, _, _ := s.geo.flight.Do(ip, func() (any, error) {
		return s.refreshGeo(ctx, ip), nil
	})
	loc := v.([2]string)
	return loc[0], loc[1]
}

// cachedGeo reads the row for ip; with fresh, only one under a day old.
func (s *Service) cachedGeo(ctx context.Context, ip string, fresh bool) (country, city string, ok bool) {
	err := s.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(country_code, ''), COALESCE(city, '') FROM ip_geolocation_cache
		  WHERE ip_address=$1 AND (NOT $2 OR cached_at > NOW() - INTERVAL '24 hours')`,
		ip, fresh).Scan(&country, &city)
	return country, city, err == nil
}

// refreshGeo asks the service and records what came of it. It returns the
// country and the city.
func (s *Service) refreshGeo(ctx context.Context, ip string) [2]string {
	// The call before this one may have just written the row.
	if country, city, ok := s.cachedGeo(ctx, ip, true); ok {
		return [2]string{country, city}
	}
	if s.geo.open() {
		country, city, _ := s.cachedGeo(ctx, ip, false)
		return [2]string{country, city}
	}
	country, city, answered := s.fetchGeoIP(ctx, ip)
	s.geo.report(answered)
	if country != "" {
		//silentwrite:ok the caller is served what was just fetched either way; a failed cache write costs one extra call to the GeoIP service on the next lookup for this address, and the row is re-written on that call
		s.db.Pool.Exec(ctx,
			`INSERT INTO ip_geolocation_cache (ip_address, country_code, city, cached_at)
			 VALUES ($1, $2, $3, NOW())
			 ON CONFLICT (ip_address) DO UPDATE SET country_code=$2, city=$3, cached_at=NOW()`,
			ip, country, city)
		return [2]string{country, city}
	}
	s.logger.Warn("the location of this address could not be read", logsafe.String("ip", ip))
	// The failure is remembered, backdated so that the service is asked again
	// in a minute. A country already stored is kept.
	if err := s.db.Pool.QueryRow(ctx,
		`INSERT INTO ip_geolocation_cache AS g (ip_address, country_code, city, cached_at)
		 VALUES ($1, '', '', NOW() - make_interval(secs => $2))
		 ON CONFLICT (ip_address) DO UPDATE SET cached_at=EXCLUDED.cached_at
		 RETURNING COALESCE(g.country_code, ''), COALESCE(g.city, '')`,
		ip, (24*time.Hour-geoRetryAfter).Seconds()).Scan(&country, &city); err != nil {
		s.logger.Warn("the failed location lookup could not be recorded", zap.Error(err))
	}
	return [2]string{country, city}
}

// fetchGeoIP asks the service once. answered is false on a sign that the
// service is unhealthy; an answer naming no country, or refusing this address
// (404, 422 and other 4xx), is one.
func (s *Service) fetchGeoIP(ctx context.Context, ip string) (country, city string, answered bool) {
	req, err := http.NewRequestWithContext(ctx, "GET",
		fmt.Sprintf("%s/%s", strings.TrimRight(s.config.GeoIPServiceURL, "/"), ip), nil)
	if err != nil {
		return "", "", false
	}
	req.Header.Set("Accept", "application/json")

	client := &http.Client{CheckRedirect: netutil.NoRedirect, Timeout: geoTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", false
	}
	defer resp.Body.Close()

	switch code := resp.StatusCode; {
	case code == http.StatusOK:
	case code == http.StatusUnauthorized, code == http.StatusForbidden, code == http.StatusProxyAuthRequired,
		code == http.StatusRequestTimeout, code == http.StatusTooManyRequests:
		return "", "", false
	case code >= 400 && code < 500:
		return "", "", true
	default:
		return "", "", false
	}

	// The two spellings sign-in's lookup reads.
	var result struct {
		CountryCode      string `json:"countryCode"`
		SnakeCountryCode string `json:"country_code"`
		City             string `json:"city"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&result); err != nil {
		return "", "", false
	}

	if result.CountryCode == "" {
		result.CountryCode = result.SnakeCountryCode
	}
	if result.CountryCode == "" {
		return "", "", true
	}
	return result.CountryCode, result.City, true
}
