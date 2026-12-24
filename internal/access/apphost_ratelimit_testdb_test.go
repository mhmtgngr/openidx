package access

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// lowerRateLimits sets the request limits for one test and restores them when
// it ends.
func lowerRateLimits(t *testing.T, session, auth int) {
	t.Helper()
	prevSession, prevAuth := appSessionRequestLimit, appAuthRequestLimit
	appSessionRequestLimit, appAuthRequestLimit = session, auth
	t.Cleanup(func() { appSessionRequestLimit, appAuthRequestLimit = prevSession, prevAuth })
}

// appGET is one GET of path on host with the given cookie, as a browser
// navigation, read to the end. The response body is returned as well.
func (p *proxyFlow) appGET(t *testing.T, host, path, cookie string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, p.srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	req.Header.Set("Cookie", cookie)
	req.Header.Set("Accept", "text/html")
	resp, err := p.client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	resp.Body.Close()
	return resp
}

// anotherSession is a second proxy session of the same route, signed in as the
// same person: its cookie.
func (p *proxyFlow) anotherSession(t *testing.T, host string) string {
	t.Helper()
	session, _ := p.signIn(t, host, "/")
	return signedIn(session)
}

// C5 A6: a session under the application limit is not affected, and the request
// over it gets 429 with Retry-After and never reaches the application. A second
// session of the same route has its own count.
func TestASessionUnderTheApplicationLimitIsUnaffectedAndOneOverItGets429(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.config.EnableRateLimit = true
	var hits atomic.Int64
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	})
	host, cookie := p.signedInRoute(t, "limited", up)
	other := p.anotherSession(t, host)
	lowerRateLimits(t, 3, 120)

	for i := 1; i <= 3; i++ {
		if resp := p.appGET(t, host, "/page", cookie); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d of the session under the limit answered %d, want 200", i, resp.StatusCode)
		}
	}
	over := p.appGET(t, host, "/page", cookie)
	if over.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the request over the limit answered %d, want 429", over.StatusCode)
	}
	secs, err := strconv.Atoi(over.Header.Get("Retry-After"))
	if err != nil || secs < 1 || secs > 60 {
		t.Fatalf("Retry-After = %q, want a whole number of seconds within the window", over.Header.Get("Retry-After"))
	}
	if n := hits.Load(); n != 3 {
		t.Fatalf("the application saw %d requests, want 3: the refused one must not be forwarded", n)
	}
	if resp := p.appGET(t, host, "/page", other); resp.StatusCode != http.StatusOK {
		t.Fatalf("a second session of the route answered %d, want 200: its count is its own", resp.StatusCode)
	}
}

// C5, the switch: with the rate limiter off (EnableRateLimit false), no request
// is limited, however far it goes over the number.
func TestTheApplicationLimitIsOffWhenTheRateLimiterIsOff(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.config.EnableRateLimit = false
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })
	host, cookie := p.signedInRoute(t, "unlimited", up)
	lowerRateLimits(t, 1, 1)

	for i := 1; i <= 5; i++ {
		if resp := p.appGET(t, host, "/page", cookie); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d answered %d with the limiter off, want 200", i, resp.StatusCode)
		}
	}
}

// C5, the failure side: when Redis cannot count, the request is allowed and the
// failure is logged; the limiter does not refuse what it cannot measure.
func TestTheApplicationLimitAllowsWhenRedisCannotCount(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.config.EnableRateLimit = true
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") })
	host, cookie := p.signedInRoute(t, "down", up)
	lowerRateLimits(t, 1, 1)
	dead := goredis.NewClient(&goredis.Options{Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond, MaxRetries: -1})
	t.Cleanup(func() { _ = dead.Close() })
	p.svc.redis.RateLimit = dead

	for i := 1; i <= 3; i++ {
		if resp := p.appGET(t, host, "/page", cookie); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d answered %d while Redis is down, want 200", i, resp.StatusCode)
		}
	}
}

// C6: the /access/.auth/ endpoints are limited per client IP. An address over
// the limit gets 429 with Retry-After; another address is unaffected.
func TestTheAuthEndpointsLimitEachClientAddressOnItsOwn(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.config.EnableRateLimit = true
	lowerRateLimits(t, 3000, 3)
	ipA := fmt.Sprintf("203.0.113.%d", 1+time.Now().UnixNano()%100)
	ipB := fmt.Sprintf("203.0.114.%d", 1+time.Now().UnixNano()%100)
	get := func(ip string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, p.srv.URL+"/access/.auth/session", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = p.ownHost
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := p.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	for i := 1; i <= 3; i++ {
		if resp := get(ipA); resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d from %s answered 429 under the limit", i, ipA)
		}
	}
	over := get(ipA)
	if over.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the request over the limit from %s answered %d, want 429", ipA, over.StatusCode)
	}
	if over.Header.Get("Retry-After") == "" {
		t.Fatal("the 429 carries no Retry-After")
	}
	if resp := get(ipB); resp.StatusCode == http.StatusTooManyRequests {
		t.Fatalf("a request from %s answered 429: another address has its own count", ipB)
	}
}

// C6, the switch: with the rate limiter off, the auth endpoints are not limited.
func TestTheAuthEndpointsAreUnlimitedWhenTheRateLimiterIsOff(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.config.EnableRateLimit = false
	lowerRateLimits(t, 3000, 1)
	for i := 1; i <= 4; i++ {
		req, err := http.NewRequest(http.MethodGet, p.srv.URL+"/access/.auth/session", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = p.ownHost
		req.Header.Set("X-Forwarded-For", "203.0.115.9")
		resp, err := p.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d answered 429 with the limiter off", i)
		}
	}
}

// C5, a route that asks for no sign-in: its requests count by client address,
// so an address over the limit gets 429 and another address is unaffected.
func TestARouteWithoutSignInLimitsEachClientAddressOnItsOwn(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.config.EnableRateLimit = true
	var hits atomic.Int64
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "public")
	})
	host := p.routeHost("public")
	p.f.seedProxyRoute(t, p.f.orgA, host, up)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET require_auth = false WHERE from_url = $1`, "https://"+host); err != nil {
		t.Fatal(err)
	}
	lowerRateLimits(t, 2, 120)
	get := func(ip string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, p.srv.URL+"/page", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := p.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	ipA := fmt.Sprintf("198.51.100.%d", 1+time.Now().UnixNano()%100)
	ipB := fmt.Sprintf("198.51.101.%d", 1+time.Now().UnixNano()%100)
	for i := 1; i <= 2; i++ {
		if resp := get(ipA); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d without sign-in answered %d under the limit, want 200", i, resp.StatusCode)
		}
	}
	if resp := get(ipA); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the request over the limit answered %d, want 429", resp.StatusCode)
	}
	if resp := get(ipB); resp.StatusCode != http.StatusOK {
		t.Fatalf("another address answered %d, want 200", resp.StatusCode)
	}
	if n := hits.Load(); n != 3 {
		t.Fatalf("the application saw %d requests, want 3", n)
	}
}

// seedRouteServiceKey makes an active service account linked to the route, with
// one active key, and returns the key's raw value.
func (p *proxyFlow) seedRouteServiceKey(t *testing.T, routeID, name string) string {
	t.Helper()
	f := p.f
	var account string
	if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO service_accounts (name, org_id, status) VALUES ($1, $2::uuid, 'active') RETURNING id::text`,
		name+"-"+f.suffix, f.orgA).Scan(&account); err != nil {
		t.Fatalf("seed service account: %v", err)
	}
	f.liveExec(t, `INSERT INTO proxy_route_service_accounts (route_id, service_account_id, org_id) VALUES ($1::uuid, $2::uuid, $3::uuid)`, routeID, account, f.orgA)
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	raw := serviceTokenPrefix + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	f.liveExec(t, `INSERT INTO api_keys (name, key_prefix, key_hash, service_account_id, scopes, status, org_id)
		VALUES ('k', $1, $2, $3::uuid, '{}', 'active', $4::uuid)`, raw[:12], hex.EncodeToString(sum[:]), account, f.orgA)
	return raw
}

// M1, the service-account request limit: a service account's requests on an
// application host are counted under that account, so the one over the limit
// gets 429 with Retry-After and is not forwarded, while another account's key on
// the same route still answers 200.
func TestAServiceAccountOverTheApplicationLimitGets429AndAnotherIsUnaffected(t *testing.T) {
	p := newProxyFlow(t)
	p.svc.config.EnableRateLimit = true
	var hits atomic.Int64
	up := scriptedUpstream(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "ok")
	})
	host := p.routeHost("machine")
	routeID := p.f.seedProxyRoute(t, p.f.orgA, host, up)
	keyA := p.seedRouteServiceKey(t, routeID, "machine-a")
	keyB := p.seedRouteServiceKey(t, routeID, "machine-b")
	lowerRateLimits(t, 2, 120)
	get := func(token string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, p.srv.URL+"/page", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "text/html")
		resp, err := p.client.Do(req)
		if err != nil {
			t.Fatalf("GET /page: %v", err)
		}
		resp.Body.Close()
		return resp
	}

	for i := 1; i <= 2; i++ {
		if resp := get(keyA); resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d of account A answered %d under the limit, want 200", i, resp.StatusCode)
		}
	}
	over := get(keyA)
	if over.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the request of account A over the limit answered %d, want 429", over.StatusCode)
	}
	secs, err := strconv.Atoi(over.Header.Get("Retry-After"))
	if err != nil || secs < 1 || secs > 120 {
		t.Fatalf("Retry-After = %q, want a whole number of seconds within the window", over.Header.Get("Retry-After"))
	}
	if n := hits.Load(); n != 2 {
		t.Fatalf("the application saw %d requests, want 2: the refused one must not be forwarded", n)
	}
	if resp := get(keyB); resp.StatusCode != http.StatusOK {
		t.Fatalf("account B on the same route answered %d, want 200: its count is its own", resp.StatusCode)
	}
}
