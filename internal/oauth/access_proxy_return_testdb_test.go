package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// The access proxy's OAuth client is one client for the whole installation, so
// an address on its list says nothing about who may receive a code there. A
// code is issued to it only for a return address on OpenIDX's own host, or on
// the host of an enabled route of the organization of the person signing in.
func TestTheAccessProxySignInReturnsOnlyToAHostOfThePersonsOrganization(t *testing.T) {
	f := newSessionEndFixture(t)
	f.cfg.AccessProxyDomain = "access.example.test"
	ctx := context.Background()
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := f.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	orgB := uuid.NewString()
	exec(`INSERT INTO organizations (id, name, slug) VALUES ($1::uuid, $2, $2)`, orgB, "other-"+f.suffix)
	route := func(org, fromURL string, enabled bool) {
		t.Helper()
		exec(`INSERT INTO proxy_routes (name, from_url, to_url, enabled, org_id)
		      VALUES ($1, $2, 'http://upstream.internal', $3, $4::uuid)`,
			uuid.NewString(), fromURL, enabled, org)
	}
	route(sessionEndOrg, "https://mine.example.test", true)
	route(sessionEndOrg, "https://Ported.Example.Test.:8443/app", true)
	route(sessionEndOrg, "http://plain.example.test", true)
	route(sessionEndOrg, "https://off.example.test", false)
	route(orgB, "https://theirs.example.test", true)
	route(sessionEndOrg, "https://gone.example.test", true)
	exec(`DELETE FROM proxy_routes WHERE from_url = 'https://gone.example.test'`)

	const cb = "/access/.auth/callback"
	allowed := []string{
		"https://mine.example.test" + cb,
		"https://mine.example.test:9443" + cb,
		"https://MINE.example.test" + cb,
		"https://mine.example.test." + cb,
		"https://ported.example.test:8443" + cb,
		"http://plain.example.test" + cb,
		"https://access.example.test" + cb,
		"http://access.example.test:8007" + cb,
		"https://session-end.test" + cb, // the issuer's host
	}
	refused := []string{
		"https://theirs.example.test" + cb,
		"https://off.example.test" + cb,
		"https://gone.example.test" + cb,
		"https://never.example.test" + cb,
		"http://mine.example.test" + cb, // the route is https
		"https://mine.example.test/other",
		"https://mine.example.test" + cb + "?next=1",
		"https://mine.example.test" + cb + "#f",
		"https://someone@mine.example.test" + cb,
		"ftp://mine.example.test" + cb,
	}
	all, err := json.Marshal(append(append([]string{}, allowed...), refused...))
	if err != nil {
		t.Fatal(err)
	}
	exec(`UPDATE oauth_clients SET redirect_uris = $1::jsonb WHERE client_id = 'access-proxy'`, string(all))
	exec(`UPDATE oauth_clients SET redirect_uris = $1::jsonb, response_types = '["code"]'::jsonb WHERE client_id = $2`, string(all), f.clientID)
	user := f.seedUser(t, "apr-user")
	f.svc.authorizeHandler = NewAuthorizeHandler(f.svc, zap.NewNop())

	codes := func() int {
		t.Helper()
		var n int
		if err := f.db.Pool.QueryRow(ctx, `SELECT count(*) FROM oauth_authorization_codes`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	request := func(method, target, contentType, body string) (*gin.Context, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		c.Request = req.WithContext(f.orgCtx)
		c.Set("user_id", user)
		return c, w
	}

	// The ways a signed-in person gets a code: completing the login, the two
	// consent endpoints.
	mints := map[string]func(clientID, redirect string) *httptest.ResponseRecorder{
		"login": func(clientID, redirect string) *httptest.ResponseRecorder {
			c, w := request(http.MethodPost, "/oauth/login", "", "")
			f.svc.issueAuthorizationCode(c, map[string]string{"client_id": clientID, "redirect_uri": redirect, "consent_granted": "true"}, user)
			return w
		},
		"consent": func(clientID, redirect string) *httptest.ResponseRecorder {
			raw, _ := json.Marshal(map[string]string{"client_id": clientID, "redirect_uri": redirect, "response_type": "code",
				"code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method": "S256"})
			c, w := request(http.MethodPost, "/oauth/authorize", "application/json", string(raw))
			f.svc.handleAuthorizeConsent(c)
			return w
		},
		"consent v2": func(clientID, redirect string) *httptest.ResponseRecorder {
			auth := GenerateRandomToken(32)
			client, err := f.svc.GetClient(f.orgCtx, clientID)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.svc.authorizeHandler.storeAuthorizationRequest(f.orgCtx, auth,
				&AuthorizeRequest{ClientID: clientID, RedirectURI: redirect, ResponseType: "code"}, client); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(map[string]string{"auth_session": auth})
			c, w := request(http.MethodPost, "/oauth/authorize/v2", "application/json", string(raw))
			f.svc.handleAuthorizeConsentV2(c)
			return w
		},
	}

	refusedAs := func(t *testing.T, w *httptest.ResponseRecorder, status int, redirect string) {
		t.Helper()
		if w.Code != status {
			t.Errorf("%s: status %d %s, want %d", redirect, w.Code, w.Body.String(), status)
		}
		host := redirect
		if u, err := url.Parse(redirect); err == nil {
			host = u.Host
		}
		if loc := w.Header().Get("Location"); loc != "" || strings.Contains(w.Body.String(), host) {
			t.Errorf("%s: the refusal sends the browser there: Location %q, body %s", redirect, loc, w.Body.String())
		}
	}

	for name, mint := range mints {
		t.Run(name, func(t *testing.T) {
			for _, redirect := range allowed {
				before := codes()
				if w := mint("access-proxy", redirect); w.Code != http.StatusOK || codes() != before+1 {
					t.Errorf("%s: %d %s, %d codes issued, want one", redirect, w.Code, w.Body.String(), codes()-before)
				}
			}
			for _, redirect := range refused {
				before := codes()
				refusedAs(t, mint("access-proxy", redirect), http.StatusForbidden, redirect)
				if got := codes() - before; got != 0 {
					t.Errorf("%s: %d codes issued, want none", redirect, got)
				}
			}
			// Another client is judged by its own list only.
			before := codes()
			if w := mint(f.clientID, "https://theirs.example.test"+cb); w.Code != http.StatusOK || codes() != before+1 {
				t.Errorf("another client: %d %s", w.Code, w.Body.String())
			}
		})
	}

	// The single sign-on fast path: a live browser session at /oauth/authorize
	// is answered with a code, or refused, without any login step.
	t.Run("browser session", func(t *testing.T) {
		sid, token := uuid.NewString(), GenerateRandomToken(32)
		exec(`INSERT INTO sessions (id, user_id, client_id, started_at, last_seen_at, expires_at, org_id)
		      VALUES ($1::uuid, $2::uuid, 'access-proxy', NOW() - interval '1 minute', NOW(), NOW() + interval '1 hour', $3::uuid)`,
			sid, user, sessionEndOrg)
		if err := f.rc.Client.Set(ctx, ssoRedisPrefix+token, sid, time.Hour).Err(); err != nil {
			t.Fatal(err)
		}
		authorize := func(redirect string) *httptest.ResponseRecorder {
			c, w := request(http.MethodGet, "/oauth/authorize?"+url.Values{
				"client_id": {"access-proxy"}, "redirect_uri": {redirect}, "response_type": {"code"},
				"scope": {"openid"}, "state": {"st-1"}, "code_challenge_method": {"S256"},
				"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}}.Encode(), "", "")
			c.Request.AddCookie(&http.Cookie{Name: f.svc.ssoCookieName(), Value: token})
			f.svc.handleAuthorize(c)
			c.Writer.WriteHeaderNow()
			return w
		}
		before := codes()
		mine := "https://mine.example.test" + cb
		if w := authorize(mine); w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), mine+"?") || codes() != before+1 {
			t.Errorf("%s: %d %s Location %q, %d codes issued, want one", mine, w.Code, w.Body.String(), w.Header().Get("Location"), codes()-before)
		}
		for _, redirect := range []string{"https://theirs.example.test" + cb, "https://off.example.test" + cb, "https://never.example.test" + cb} {
			before := codes()
			refusedAs(t, authorize(redirect), http.StatusForbidden, redirect)
			if got := codes() - before; got != 0 {
				t.Errorf("%s: %d codes issued, want none", redirect, got)
			}
		}
	})

	// An answer that carries no code is sent to the address too, and before
	// anyone has signed in: prompt=none with no session answers login_required.
	t.Run("an error answer", func(t *testing.T) {
		authorize := func(redirect string) *httptest.ResponseRecorder {
			c, w := request(http.MethodGet, "/oauth/authorize?"+url.Values{
				"client_id": {"access-proxy"}, "redirect_uri": {redirect}, "response_type": {"code"},
				"scope": {"openid"}, "state": {"st-2"}, "prompt": {"none"}, "code_challenge_method": {"S256"},
				"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}}.Encode(), "", "")
			f.svc.handleAuthorize(c)
			c.Writer.WriteHeaderNow()
			return w
		}
		mine := "https://mine.example.test" + cb
		w := authorize(mine)
		if loc := w.Header().Get("Location"); w.Code != http.StatusFound || !strings.HasPrefix(loc, mine+"?") || !strings.Contains(loc, "error=login_required") {
			t.Errorf("%s: %d %s Location %q, want the error sent to the served address", mine, w.Code, w.Body.String(), loc)
		}
		for _, redirect := range []string{"https://theirs.example.test" + cb, "https://off.example.test" + cb, "https://never.example.test" + cb} {
			refusedAs(t, authorize(redirect), http.StatusForbidden, redirect)
		}

		// /oauth/authorize/v2 answers the same request the same way.
		v2 := func(redirect string) *httptest.ResponseRecorder {
			c, w := request(http.MethodGet, "/oauth/authorize/v2?"+url.Values{
				"client_id": {"access-proxy"}, "redirect_uri": {redirect}, "response_type": {"code"},
				"scope": {"openid"}, "state": {"st-3"}, "prompt": {"none"}, "code_challenge_method": {"S256"},
				"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}}.Encode(), "", "")
			f.svc.handleAuthorizeV2(c)
			c.Writer.WriteHeaderNow()
			return w
		}
		w = v2(mine)
		if loc := w.Header().Get("Location"); w.Code != http.StatusFound || !strings.HasPrefix(loc, mine+"?") || !strings.Contains(loc, "error=login_required") {
			t.Errorf("v2 %s: %d %s Location %q, want the error sent to the served address", mine, w.Code, w.Body.String(), loc)
		}
		for _, redirect := range []string{"https://theirs.example.test" + cb, "https://off.example.test" + cb, "https://never.example.test" + cb} {
			refusedAs(t, v2(redirect), http.StatusForbidden, redirect)
		}
	})

	// A code already stored for an address that does not qualify, as one issued
	// before an upgrade or before the route was disabled, buys no token.
	t.Run("token", func(t *testing.T) {
		exchange := func(clientID, secret, redirect string) *httptest.ResponseRecorder {
			code := GenerateRandomToken(32)
			verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
			exec(`INSERT INTO oauth_authorization_codes (code, client_id, user_id, redirect_uri, scope, state, nonce,
			        code_challenge, code_challenge_method, expires_at, org_id, resource)
			      VALUES ($1, $2, $3::uuid, $4, 'openid', '', '', 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM', 'S256',
			        NOW() + interval '5 minutes', $5::uuid, '')`, code, clientID, user, redirect, sessionEndOrg)
			c, w := request(http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", url.Values{
				"grant_type": {"authorization_code"}, "code": {code}, "client_id": {clientID}, "client_secret": {secret},
				"redirect_uri": {redirect}, "code_verifier": {verifier}}.Encode())
			f.svc.handleAuthorizationCodeGrant(c)
			return w
		}
		if w := exchange("access-proxy", "", "https://mine.example.test"+cb); w.Code != http.StatusOK {
			t.Errorf("a route of the person's organization: %d %s", w.Code, w.Body.String())
		}
		for _, redirect := range []string{"https://theirs.example.test" + cb, "https://off.example.test" + cb} {
			w := exchange("access-proxy", "", redirect)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_grant") {
				t.Errorf("%s: %d %s, want invalid_grant", redirect, w.Code, w.Body.String())
			}
		}
		if w := exchange(f.clientID, f.secret, "https://theirs.example.test"+cb); w.Code != http.StatusOK {
			t.Errorf("another client: %d %s", w.Code, w.Body.String())
		}
	})

	// A route lookup that fails refuses.
	t.Run("the route lookup fails", func(t *testing.T) {
		exec(`ALTER TABLE proxy_routes RENAME TO proxy_routes_unreadable`)
		defer exec(`ALTER TABLE proxy_routes_unreadable RENAME TO proxy_routes`)
		for name, mint := range mints {
			before := codes()
			redirect := "https://mine.example.test" + cb
			refusedAs(t, mint("access-proxy", redirect), http.StatusServiceUnavailable, redirect)
			if codes() != before {
				t.Errorf("%s: a code was issued while the routes could not be read", name)
			}
			// OpenIDX's own host needs no route.
			before = codes()
			if w := mint("access-proxy", "https://access.example.test"+cb); w.Code != http.StatusOK || codes() != before+1 {
				t.Errorf("%s: own host: %d %s", name, w.Code, w.Body.String())
			}
		}
	})
}
