package oauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/middleware"
)

// The callback address of a sign-in someone else started is refused, and stays
// good in the browser that did start it.
func TestAProviderCallbackBelongsToTheBrowserThatStartedIt(t *testing.T) {
	x := newExternalHarness(t)
	user := x.seedUser(middleware.DefaultOrgID, "flow")
	sub := "flow-" + x.suffix
	x.exec(`UPDATE users SET idp_id = $1::uuid, external_user_id = $2 WHERE id = $3::uuid`, x.idp, sub, user)

	x.beforeCallback = func(callback string) {
		mine := x.jar
		x.jar = nil
		if w := x.get(callback); w.Code != http.StatusBadRequest {
			t.Errorf("another browser: %d %s", w.Code, w.Header().Get("Location"))
		}
		x.jar = mine
	}
	run := x.ssoSignIn(sub, "", nil, nil)
	issuedCode(t, run.callback)
	if len(x.jar) != 0 {
		t.Errorf("the flow's cookie was not cleared: %v", x.jar)
	}
}

func TestTheFlowCookieReachesTheIssuerFromATenantsHost(t *testing.T) {
	for _, tc := range []struct{ base, issuer, host, want string }{
		{"", "https://id.example.test", "id.example.test", ""},
		{"example.test", "https://id.example.test", "acme.example.test:443", "example.test"},
		{"example.test", "https://id.other.test", "acme.example.test", ""},
		{"example.test", "https://id.example.test", "example.test.evil.test", ""},
	} {
		s := &Service{tenantBaseDomain: tc.base, issuer: tc.issuer, logger: zap.NewNop()}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		c.Request.Host = tc.host
		s.bindFlowToBrowser(c, "st", time.Minute)
		ck := w.Result().Cookies()[0]
		if ck.Domain != tc.want || !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode {
			t.Errorf("%+v: cookie %+v", tc, ck)
		}
	}
}

// The Secure flag follows the console's own cookie: off only where no TLS is
// served outside production.
func TestTheFlowCookiesSecureFlag(t *testing.T) {
	for _, tc := range []struct {
		issuer, env string
		want        bool
	}{
		{"https://id.example.test", "development", true},
		{"http://id.example.test", "production", true},
		{"http://localhost:8080", "development", false},
	} {
		s := &Service{issuer: tc.issuer, config: &config.Config{Environment: tc.env}, logger: zap.NewNop()}
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		if got := s.flowCookie(c, "st", "1", 60).Secure; got != tc.want {
			t.Errorf("%+v: Secure = %v", tc, got)
		}
	}
}

// Every token is signed with the same keys. One made for something else ends no
// session, and an ID token is not a security event.
func TestATokenIsTakenOnlyForWhatItIs(t *testing.T) {
	x := newExternalHarness(t)
	s := x.issuer
	user := x.seedUser(middleware.DefaultOrgID, "hint")
	kid, key := s.signingKey()
	sign := func(typ string, extra jwt.MapClaims) string {
		claims := jwt.MapClaims{"iss": s.issuer, "sub": user, "aud": "admin-console", "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range extra {
			claims[k] = v
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"], tok.Header["typ"] = kid, typ
		raw, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	live := func() string {
		x.exec(`DELETE FROM sessions WHERE user_id = $1::uuid`, user)
		return x.scalar(`INSERT INTO sessions (id, user_id, client_id, ip_address, user_agent, started_at, last_seen_at, expires_at, org_id)
			VALUES (gen_random_uuid(), $1::uuid, 'admin-console', '203.0.113.9', 'test', now(), now(), now() + interval '1 hour', $2::uuid) RETURNING id::text`,
			user, middleware.DefaultOrgID)
	}
	ended := func(id string) bool {
		return x.scalar(`SELECT (NOT EXISTS (SELECT 1 FROM sessions WHERE id = $1::uuid AND NOT COALESCE(revoked,false)))::text`, id) == "true"
	}
	for name, tc := range map[string]struct {
		token string
		ends  bool
	}{
		"ID token":       {sign("JWT", nil), true},
		"access token":   {sign("at+jwt", jwt.MapClaims{"client_id": "admin-console"}), true},
		"logout token":   {sign("logout+jwt", nil), false},
		"security event": {sign("secevent+jwt", nil), false},
	} {
		id := live()
		x.get("/oauth/logout?" + url.Values{"id_token_hint": {tc.token}}.Encode())
		if got := ended(id); got != tc.ends {
			t.Errorf("%s as hint: session ended = %v, want %v", name, got, tc.ends)
		}
	}
	if _, err := s.validateInboundSET(t.Context(), sign("JWT", nil)); err == nil {
		t.Error("an ID token was taken as a security event")
	}
}
