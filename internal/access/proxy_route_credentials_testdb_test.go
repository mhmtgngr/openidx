package access

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/openidx/openidx/internal/common/middleware"
)

// AN OPENIDX ACCESS TOKEN IS NOT A SESSION ON AN APPLICATION'S HOSTNAME.
//
// On a route that asks for sign-in, the route's own session cookie is the
// credential a person presents, and a service token the route admits is the
// one a machine presents. A general API bearer is neither: it was minted for
// OpenIDX's own APIs, not for one application, so a request that carries one
// and no session of the route is refused with 401 credential_not_for_route.
// The token is not verified for that answer, and the application never sees
// the request.

// proxyFlowToken signs an access token with the stand-in issuer's key, from
// claims the case chooses, so a case can name no subject or any other shape.
func proxyFlowToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = proxyFlowKid
	tok.Header["typ"] = middleware.AccessTokenType
	signed, err := tok.SignedString(bearerKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signed
}

// assertCredentialNotForRoute is the refusal of a bearer that is not a session
// of the route: 401 with its code, and no redirect to sign in, which would
// suggest that signing in would have helped.
func assertCredentialNotForRoute(t *testing.T, what string, resp *http.Response, body string) {
	t.Helper()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "credential_not_for_route") {
		t.Errorf("%s: %d %s, want 401 credential_not_for_route", what, resp.StatusCode, body)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Errorf("%s: redirected to %q, want no redirect for a credential that is refused", what, loc)
	}
}

// Allowed: the route's own session, with or without an API bearer the
// application receives as its own. Refused: an API bearer alone, whoever it
// was issued to, and a bearer presented with another route's session. Unchanged:
// a request with no bearer is sent to sign in, and the access API still takes
// the same bearer.
func TestAnAPIBearerIsNotASessionOnAnApplicationHost(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")
	sibling, _ := p.signIn(t, r.sibling, "/")
	bearer := p.issuer.bearer(t, p.f.userA, p.f.orgA, "staff")

	// Allowed: the route's own session.
	resp, body := p.send(t, http.MethodGet, r.app, "/payslips", http.Header{"Cookie": {signedIn(session)}}, "")
	if resp.StatusCode != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("the route's own session: %d %q", resp.StatusCode, body)
	}
	if got := r.appUp.last(t).Header.Get("X-Forwarded-User"); got != p.f.userA {
		t.Errorf("X-Forwarded-User = %q, want the session's user", got)
	}

	// Allowed: the same session with the application's own bearer, which
	// goes through unchanged.
	resp, body = p.send(t, http.MethodGet, r.app, "/payslips", http.Header{
		"Cookie": {signedIn(session)}, "Authorization": {"Bearer " + bearer},
	}, "")
	if resp.StatusCode != http.StatusOK || body != "upstream-ok" {
		t.Fatalf("the route's own session with a bearer: %d %q", resp.StatusCode, body)
	}
	if got := r.appUp.last(t).Header.Get("Authorization"); got != "Bearer "+bearer {
		t.Errorf("the application received Authorization %q, want the bearer unchanged", got)
	}

	// Refused: a bearer with no session of the route, whoever it names.
	machine := proxyFlowToken(t, jwt.MapClaims{
		"sub": "", "client_id": "batch-job", middleware.APIAccessClaim: true,
		middleware.OrgIDClaim: p.f.orgA, "exp": time.Now().Add(time.Hour).Unix(),
	})
	refused := map[string]string{
		"a staff member's token":         "Bearer " + bearer,
		"the organization's admin":       "Bearer " + p.issuer.bearer(t, p.f.adminA, p.f.orgA, "admin"),
		"the organization's super admin": "Bearer " + p.issuer.bearer(t, p.f.superA, p.f.orgA, "super_admin"),
		"another organization's admin":   "Bearer " + p.issuer.bearer(t, p.f.adminB, p.f.orgB, "admin"),
		"a token naming no subject":      "Bearer " + machine,
		"a value that is not a token":    "Bearer not-a-token",
		"the scheme in lower case":       "bearer " + bearer,
	}
	before := r.appUp.count()
	for name, auth := range refused {
		resp, body := p.send(t, http.MethodGet, r.app, "/payslips", http.Header{"Authorization": {auth}}, "")
		assertCredentialNotForRoute(t, name, resp, body)
	}
	resp, body = p.send(t, http.MethodGet, r.app, "/payslips", http.Header{
		"Cookie": {signedIn(sibling)}, "Authorization": {"Bearer " + bearer},
	}, "")
	assertCredentialNotForRoute(t, "a bearer with another route's session", resp, body)
	if n := r.appUp.count() - before; n != 0 {
		t.Errorf("refused requests reached the application %d times", n)
	}

	// Unchanged: no credential, or one that is not a bearer, is sent to sign in.
	for name, header := range map[string]http.Header{
		"no credential":      {},
		"a Basic credential": {"Authorization": {"Basic YXBwOmFwcA=="}},
	} {
		resp, _ := p.send(t, http.MethodGet, r.app, "/payslips", header, "")
		if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/access/.auth/login") {
			t.Errorf("%s: %d %q, want a redirect to sign in", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// Unchanged: a route that needs no sign-in forwards the bearer as the
	// application's own.
	resp, _ = p.send(t, http.MethodGet, r.open, "/status", http.Header{"Authorization": {"Bearer " + bearer}}, "")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("an open route with a bearer: %d, want 200", resp.StatusCode)
	} else if got := r.openUp.last(t).Header.Get("Authorization"); got != "Bearer "+bearer {
		t.Errorf("an open route received Authorization %q, want the bearer unchanged", got)
	}

	// Unchanged: the access API takes the same bearer on the proxy's domain.
	if resp, body := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/routes", p.asAdmin(t, p.f.adminA, p.f.orgA, ""), ""); resp.StatusCode != http.StatusOK {
		t.Errorf("the access API with an admin's bearer: %d %s, want 200", resp.StatusCode, body)
	}
}

// Forward-auth under production wiring, where the bearer middleware has
// verified the call's own bearer before the endpoint. The route's session
// passes; a bearer with no session of the route is refused, and no identity
// is answered for it.
func TestForwardAuthRefusesAnAPIBearerWithoutTheRoutesSession(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")
	sibling, _ := p.signIn(t, r.sibling, "/")
	bearer := "Bearer " + p.issuer.bearer(t, p.f.userA, p.f.orgA, "staff")
	decide := func(host string, header http.Header) (*http.Response, string) {
		t.Helper()
		h := header.Clone()
		h.Set("X-Forwarded-Host", host)
		h.Set("X-Forwarded-Uri", "/payslips")
		return p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide", h, "")
	}

	resp, body := decide(r.app, http.Header{"Cookie": {signedIn(session)}, "Authorization": {bearer}})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != p.f.userA {
		t.Fatalf("the route's session with a bearer: %d user %q %s", resp.StatusCode, resp.Header.Get("X-Forwarded-User"), body)
	}

	resp, body = decide(r.app, http.Header{"Authorization": {bearer}})
	assertCredentialNotForRoute(t, "a bearer alone", resp, body)
	if got := resp.Header.Get("X-Forwarded-User"); got != "" {
		t.Errorf("a refused bearer was answered as user %q", got)
	}
	resp, body = decide(r.app, http.Header{"Cookie": {signedIn(sibling)}, "Authorization": {bearer}})
	assertCredentialNotForRoute(t, "a bearer with another route's session", resp, body)
	resp, body = decide(r.sibling, http.Header{"Authorization": {bearer}})
	assertCredentialNotForRoute(t, "a bearer alone on another route", resp, body)
}

// Forward-auth under development wiring, where no bearer is checked before the
// endpoint: the route's session alone passes, a bearer alone is refused, and a
// request with no credential is sent to sign in.
func TestForwardAuthInDevelopmentRefusesAnAPIBearerWithoutTheRoutesSession(t *testing.T) {
	p := newProxyFlowWith(t, false)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")
	decide := func(header http.Header) (*http.Response, string) {
		t.Helper()
		h := header.Clone()
		h.Set("X-Forwarded-Host", r.app)
		h.Set("X-Forwarded-Uri", "/payslips")
		return p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide", h, "")
	}

	resp, body := decide(http.Header{"Cookie": {signedIn(session)}})
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Forwarded-User") != p.f.userA {
		t.Fatalf("the route's session: %d user %q %s", resp.StatusCode, resp.Header.Get("X-Forwarded-User"), body)
	}
	resp, body = decide(http.Header{"Authorization": {"Bearer " + p.issuer.bearer(t, p.f.userA, p.f.orgA, "staff")}})
	assertCredentialNotForRoute(t, "a bearer alone", resp, body)
	resp, _ = decide(http.Header{})
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/access/.auth/login") {
		t.Errorf("no credential: %d %q, want a redirect to sign in", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// A refused bearer is audited as a denial with its reason, and names no
// person: nothing reads it as one, so the event has no actor. A request on the
// route's own session is not a denial. The refusal does not depend on the
// token: with no JWKS the bearer cannot be verified at all, and the answer is
// the same.
func TestARefusedBearerIsAuditedAndNeverReadAsAPerson(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")

	var mu sync.Mutex
	var events []map[string]interface{}
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var ev map[string]interface{}
		_ = json.NewDecoder(req.Body).Decode(&ev)
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(sink.Close)
	p.svc.auditURL = sink.URL
	p.svc.oauthJWKSURL = ""

	denials := func() []map[string]interface{} {
		mu.Lock()
		defer mu.Unlock()
		var out []map[string]interface{}
		for _, ev := range events {
			if ev["action"] == "proxy_access_denied" {
				out = append(out, ev)
			}
		}
		return out
	}

	// Allowed: the route's own session is not a denial.
	if resp, body := p.send(t, http.MethodGet, r.app, "/payslips", http.Header{"Cookie": {signedIn(session)}}, ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("the route's own session: %d %s", resp.StatusCode, body)
	}
	resp, body := p.send(t, http.MethodGet, r.app, "/payslips", http.Header{
		"Authorization": {"Bearer " + p.issuer.bearer(t, p.f.userA, p.f.orgA, "staff")},
	}, "")
	assertCredentialNotForRoute(t, "a bearer alone", resp, body)

	deadline := time.Now().Add(5 * time.Second)
	for len(denials()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := denials()
	if len(got) != 1 {
		t.Fatalf("%d denials audited, want 1: the refused bearer", len(got))
	}
	ev := got[0]
	details, _ := ev["details"].(map[string]interface{})
	if details["reason"] != "credential_not_for_route" || details["credential"] != "bearer" || ev["target_id"] != r.appRoute {
		t.Errorf("the refusal was audited as %v for %v, want reason credential_not_for_route, credential bearer, the route", details, ev["target_id"])
	}
	if actor, ok := ev["actor_id"]; ok {
		t.Errorf("a refused bearer was audited with actor %v", actor)
	}
}
