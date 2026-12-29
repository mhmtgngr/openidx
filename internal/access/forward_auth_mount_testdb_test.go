package access

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/apikeys"
	"github.com/openidx/openidx/internal/common/cell"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/organization"
	"github.com/openidx/openidx/internal/revocation"
)

// productionMount replaces p's server with the routes mounted as
// cmd/access-service/main.go mounts them outside development: the revocation
// record and the tenant resolver on the router, and AuthWithAPIKey with the
// API key validator and the cell guard handed to RegisterRoutes. fallback is
// DEFAULT_ORG_FALLBACK, off unless an install sets it.
func (p *proxyFlow) productionMount(t *testing.T, fallback bool) {
	t.Helper()
	svc, cfg, log := p.svc, p.svc.config, zap.NewNop()
	lookup := organization.NewOrgLookup(organization.NewService(p.f.db, svc.redis, cfg, log))
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(middleware.SecurityHeadersForEnv(cfg.IsProduction()))
	r.Use(middleware.CSRFProtection(middleware.CSRFConfig{Enabled: true}, log))
	r.Use(middleware.CORSAllowlist(cfg.ConsoleOrigins()))
	r.Use(middleware.RevocationRecord(svc.redis.RevocationDB(), log))
	r.Use(HostOrganization(middleware.TenantResolver(lookup, middleware.TenantResolverConfig{
		DefaultOrgFallback: fallback, DefaultOrgID: middleware.DefaultOrgID, Logger: log,
	})))
	keys := apikeys.NewService(p.f.db, svc.redis, log)
	RegisterRoutes(r, svc, middleware.AuthWithAPIKey(cfg.OAuthJWKSURL, keys.MiddlewareValidator()), cell.Guard(cfg.CellID, log))
	srv := httptest.NewServer(svc.ApplicationHandler(r, log, func(c *gin.Context) { c.Next() }))
	t.Cleanup(srv.Close)
	p.srv = srv
}

// An edge asks forward-auth about a browser that holds the proxy session cookie
// and no bearer. The endpoint decides that itself in production too.
func TestForwardAuthMountedAsProductionDecidesByItself(t *testing.T) {
	for name, fallback := range map[string]bool{"fallback off": false, "fallback on": true} {
		t.Run(name, func(t *testing.T) { forwardAuthDecidesByItself(t, fallback) })
	}
}

func forwardAuthDecidesByItself(t *testing.T, fallback bool) {
	p := newProxyFlow(t)
	p.productionMount(t, fallback)
	up := newRecordingUpstream(t)
	host, _ := p.appHostRoute(t, "edge-a", up.srv.URL, true)
	openHost, _ := p.appHostRoute(t, "edge-open", up.srv.URL, false)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	cookie, _ := p.signIn(t, host, "")
	session := cookie.Name + "=" + cookie.Value

	decide := func(asked string, h http.Header) (*http.Response, string) {
		t.Helper()
		h = h.Clone()
		if h == nil {
			h = http.Header{}
		}
		h.Set("X-Forwarded-Host", asked)
		h.Set("X-Forwarded-Uri", "/payslips")
		return p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide", h, "")
	}
	spoof := func(h http.Header) http.Header {
		for _, name := range []string{"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Name", "X-Forwarded-Roles"} {
			h.Set(name, "intruder")
		}
		h.Set("X-Org-Slug", "tenant-"+p.f.suffix)
		return h
	}
	noIdentity := func(what string, resp *http.Response) {
		t.Helper()
		for _, name := range []string{"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Name", "X-Forwarded-Roles", "X-Forwarded-Route"} {
			if v := resp.Header.Get(name); v != "" {
				t.Errorf("%s was answered %s: %q", what, name, v)
			}
		}
	}

	resp, body := decide(host, http.Header{"Cookie": {session}})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != p.f.userA ||
		resp.Header.Get("X-Forwarded-Email") != "user-a@example.test" || resp.Header.Get("X-Forwarded-Roles") != "staff" {
		t.Fatalf("the route's session: %d user %q email %q roles %q %s", resp.StatusCode,
			resp.Header.Get("X-Forwarded-User"), resp.Header.Get("X-Forwarded-Email"), resp.Header.Get("X-Forwarded-Roles"), body)
	}

	// Spoofed identity headers change nothing, with or without a session.
	resp, _ = p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide",
		spoof(http.Header{"Cookie": {session}, "X-Forwarded-Host": {host}}), "")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != p.f.userA ||
		resp.Header.Get("X-Forwarded-Email") != "user-a@example.test" || resp.Header.Get("X-Forwarded-Roles") != "staff" {
		t.Errorf("spoofed headers on a session: %d user %q", resp.StatusCode, resp.Header.Get("X-Forwarded-User"))
	}

	anonymous, anonymousBody := decide(host, spoof(http.Header{}))
	if anonymous.StatusCode != http.StatusFound || anonymous.Header.Get("Location") != "/access/.auth/login?redirect_url=%2Fpayslips" {
		t.Fatalf("anonymous: %d %q, want a redirect to sign in", anonymous.StatusCode, anonymous.Header.Get("Location"))
	}
	noIdentity("an anonymous caller", anonymous)
	// A host with no route is answered the same, so the answer does not say
	// which hosts are published.
	unknown, unknownBody := decide(p.routeHost("nothing-here"), nil)
	if unknown.StatusCode != anonymous.StatusCode || unknown.Header.Get("Location") != anonymous.Header.Get("Location") || unknownBody != anonymousBody {
		t.Errorf("a host with no route: %d %q %q, want what a protected one answers", unknown.StatusCode, unknown.Header.Get("Location"), unknownBody)
	}

	// A route with no sign-in admits an anonymous caller and names nobody.
	resp, _ = decide(openHost, spoof(http.Header{}))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != "" || resp.Header.Get("X-Forwarded-Roles") != "" {
		t.Errorf("a route with no sign-in: %d user %q", resp.StatusCode, resp.Header.Get("X-Forwarded-User"))
	}

	// Bearer tokens: beside the session an OpenIDX token is consumed, alone it
	// is refused, and a revoked or another organization's one is refused.
	bearer := "Bearer " + p.issuer.bearer(t, p.f.userA, p.f.orgA, "staff")
	resp, _ = decide(host, http.Header{"Cookie": {session}, "Authorization": {bearer}})
	if got, ok := resp.Header["Authorization"]; resp.StatusCode != http.StatusOK || !ok || got[0] != "" {
		t.Errorf("session and bearer: %d Authorization %q, want it answered empty", resp.StatusCode, got)
	}
	resp, body = decide(host, http.Header{"Authorization": {bearer}})
	assertCredentialNotForRoute(t, "a bearer alone", resp, body)
	noIdentity("a bearer alone", resp)
	other := "Bearer " + p.issuer.bearer(t, p.f.adminB, p.f.orgB, "staff")
	if resp, body = decide(host, http.Header{"Cookie": {session}, "Authorization": {other}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("another organization's token: %d %s, want 403", resp.StatusCode, body)
	}

	// Service accounts' keys: the route's listed one is admitted, a key the
	// route does not list is not, and one beside a session never reaches the app.
	q := func(sql string, args ...interface{}) string {
		t.Helper()
		var v string
		if err := p.f.db.Pool.QueryRow(p.f.ctx, sql, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return v
	}
	sa := q(`INSERT INTO service_accounts (name, org_id, status) VALUES ($1, $2::uuid, 'active') RETURNING id::text`, "edge-"+p.f.suffix, p.f.orgA)
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	key := "oidx_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(key))
	q(`INSERT INTO api_keys (name, key_prefix, key_hash, service_account_id, scopes, status, org_id)
		VALUES ('k', $1, $2, $3::uuid, '{}', 'active', $4::uuid) RETURNING id::text`, key[:12], hex.EncodeToString(sum[:]), sa, p.f.orgA)
	if resp, body = decide(host, http.Header{"Authorization": {"Bearer " + key}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a key the route does not list: %d %s, want 403", resp.StatusCode, body)
	}
	resp, _ = decide(openHost, http.Header{"Authorization": {"Bearer " + key}})
	if got, ok := resp.Header["Authorization"]; resp.StatusCode != http.StatusOK || !ok || got[0] != "" {
		t.Errorf("an API key on a route with no sign-in: %d Authorization %q, want it answered empty", resp.StatusCode, got)
	}
	q(`INSERT INTO proxy_route_service_accounts (route_id, service_account_id, org_id)
		SELECT id, $1::uuid, org_id FROM proxy_routes WHERE name = $2 RETURNING route_id::text`, sa, "edge-a-"+p.f.suffix)
	resp, body = decide(host, http.Header{"Authorization": {"Bearer " + key}})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != "service-account:"+sa {
		t.Errorf("the route's service account: %d user %q %s", resp.StatusCode, resp.Header.Get("X-Forwarded-User"), body)
	}

	// Another organization's session is refused: a session of organization A
	// presented where the route is organization B's.
	hostB := p.routeHost("edge-b")
	q(`INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth, allowed_roles)
		VALUES ($1::uuid, $2, $3, $4, true, '["staff"]') RETURNING id::text`, p.f.orgB, "edge-b-"+p.f.suffix, "https://"+hostB, up.srv.URL)
	seed := func(token, org, user string) {
		t.Helper()
		blob, err := json.Marshal(map[string]interface{}{
			"id": token, "user_id": user, "email": "b@example.test", "roles": []string{"staff"},
			"host": sessionHost(hostB), "org_id": org,
			"expires": time.Now().Add(time.Hour).Unix(), "last_active": time.Now().Unix(), "iat": time.Now().Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.svc.redis.Client.Set(t.Context(), "proxy_session:"+hashToken(token), blob, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
	}
	seed("edge-foreign-"+p.f.suffix, p.f.orgA, p.f.userA)
	resp, _ = decide(hostB, http.Header{"Cookie": {cookie.Name + "=edge-foreign-" + p.f.suffix}})
	if resp.StatusCode != http.StatusFound {
		t.Errorf("another organization's session: %d, want a redirect to sign in", resp.StatusCode)
	}
	noIdentity("another organization's session", resp)
	// Organization B's own session is admitted with no X-Org-Slug: the route
	// names the organization.
	seed("edge-own-"+p.f.suffix, p.f.orgB, p.f.adminB)
	resp, body = decide(hostB, http.Header{"Cookie": {cookie.Name + "=edge-own-" + p.f.suffix}})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != p.f.adminB {
		t.Errorf("the other organization's own session on its route: %d user %q %s", resp.StatusCode, resp.Header.Get("X-Forwarded-User"), body)
	}

	// A bearer is held to the route's organization, whatever the caller's
	// X-Org-Slug says.
	resp, body = decide(hostB, http.Header{"Cookie": {cookie.Name + "=edge-own-" + p.f.suffix}, "Authorization": {other}})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != p.f.adminB {
		t.Errorf("a token of the route's organization beside its session: %d %s, want 200", resp.StatusCode, body)
	}
	resp, body = decide(hostB, spoof(http.Header{"Cookie": {cookie.Name + "=edge-own-" + p.f.suffix}, "Authorization": {bearer}}))
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("another organization's token with its X-Org-Slug: %d %s, want 403", resp.StatusCode, body)
	}

	// A revoked session is refused.
	if err := revocation.RevokeUserTokens(t.Context(), p.svc.redis.RevocationDB(), p.f.userA); err != nil {
		t.Fatal(err)
	}
	resp, body = decide(host, http.Header{"Cookie": {session}})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "access revoked") {
		t.Errorf("a revoked session: %d %s, want 401 access revoked", resp.StatusCode, body)
	}
	noIdentity("a revoked session", resp)
	if resp, body = decide(host, http.Header{"Cookie": {session}, "Authorization": {bearer}}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("a revoked token: %d %s, want 401", resp.StatusCode, body)
	}
}
