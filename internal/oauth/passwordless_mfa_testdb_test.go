package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/risk"
)

const pwlessChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

func (x *externalHarness) approvedQR(user string) string {
	x.t.Helper()
	token := GenerateRandomToken(32)
	x.exec(`INSERT INTO qr_login_sessions (id, session_token, qr_code_data, status, user_id, ip_address, created_at, expires_at, approved_at, org_id)
		VALUES (gen_random_uuid(), $1, '{}', 'approved', $2::uuid, '203.0.113.9', NOW(), NOW() + interval '5 minutes', NOW(), $3::uuid)`,
		token, user, middleware.DefaultOrgID)
	return token
}

func (x *externalHarness) pollQR(user string) (int, map[string]interface{}) {
	x.t.Helper()
	token, login := x.approvedQR(user), x.loginSession()
	x.issuer.redis.Client.Set(context.Background(), "qr_oauth:"+token, login, time.Minute)
	w := x.get("/oauth/qr-login/poll?" + url.Values{"session_token": {token}, "login_session": {login}}.Encode())
	var out map[string]interface{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// A QR sign-in answers to the MFA decision a password sign-in answers to.
func TestAQRSignInAsksForTheSecondFactor(t *testing.T) {
	x := newExternalHarness(t)
	plain, _, _ := x.linkedUser("qr-plain")
	if status, out := x.pollQR(plain); status != 200 || out["redirect_url"] == nil {
		t.Fatalf("a user with no factor: %d %v, want a code", status, out)
	}

	user, _, secret := x.linkedUser("qr-totp", "totp")
	status, out := x.pollQR(user)
	if status != 200 || out["mfa_required"] != true || out["redirect_url"] != nil || x.codes(user) != 0 {
		t.Fatalf("a user with a second factor: %d %v and %d codes, want the challenge and none", status, out, x.codes(user))
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	status, out = x.post("/oauth/mfa-verify", "", map[string]interface{}{"mfa_session": out["mfa_session"], "code": code, "method": "totp"})
	if status != 200 || out["redirect_url"] == nil {
		t.Fatalf("the second factor: %d %v, want a code", status, out)
	}
	if amr := x.scalar(`SELECT array_to_string(ARRAY(SELECT jsonb_array_elements_text(to_jsonb(auth_methods))), ',') FROM sessions WHERE user_id = $1::uuid`, user); amr == "" || amr[:3] != "swk" {
		t.Errorf("the session records %q, want the phone's key as the first factor", amr)
	}

	x.exec(`INSERT INTO mfa_policies (name, description, enabled, priority, conditions, required_methods, grace_period_hours, org_id)
		VALUES ('require-totp', '', true, 10, '{}', '["totp"]', 0, $1::uuid)`, middleware.DefaultOrgID)
	if status, out := x.pollQR(plain); status != http.StatusForbidden || out["error"] != "mfa_enrollment_required" {
		t.Errorf("a user without the method the policy names: %d %v", status, out)
	}
}

// A passkey whose authenticator verified the person is two factors. One that
// only proved possession is one, and a policy that names other methods binds
// both.
func TestAPasskeySignInAnswersToTheMFADecision(t *testing.T) {
	x := newExternalHarness(t)
	user, _, _ := x.linkedUser("pk", "totp")
	needsMore := func(verified bool) (bool, int) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/oauth/passkey-finish", nil).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: middleware.DefaultOrgID}))
		return x.issuer.passwordlessNeedsMore(c, user, map[string]string{"client_id": "admin-console"}, "hwk", verified), w.Code
	}
	if more, _ := needsMore(true); more {
		t.Error("a verified passkey was challenged again")
	}
	if more, _ := needsMore(false); !more {
		t.Error("possession of a key alone signed in a user with a second factor")
	}
	x.exec(`INSERT INTO mfa_policies (name, description, enabled, priority, conditions, required_methods, grace_period_hours, org_id)
		VALUES ('require-totp', '', true, 10, '{}', '["totp"]', 0, $1::uuid)`, middleware.DefaultOrgID)
	if more, _ := needsMore(true); !more {
		t.Error("a policy that requires TOTP let a passkey through without it")
	}
	x.exec(`UPDATE mfa_policies SET required_methods = '["webauthn"]' WHERE name = 'require-totp'`)
	if more, _ := needsMore(true); more {
		t.Error("a policy that requires passkeys refused a verified passkey")
	}
	x.exec(`UPDATE users SET enabled = false WHERE id = $1::uuid`, user)
	if more, status := needsMore(true); !more || status != http.StatusForbidden {
		t.Errorf("a disabled account: more=%v, %d", more, status)
	}
}

func (x *externalHarness) ssoWithScope(scope, sub, email string) *httptest.ResponseRecorder {
	x.t.Helper()
	w := x.get("/oauth/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {"admin-console"}, "redirect_uri": {"http://localhost:3000/login"},
		"scope": {scope}, "state": {"st-2"}, "prompt": {"login"}, "code_challenge": {pwlessChallenge}, "code_challenge_method": {"S256"},
		"idp_hint": {x.idp},
	}.Encode())
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || loc.Query().Get("error") != "" {
		return w
	}
	code := x.provider.codeWith(sub, email, map[string]interface{}{"nonce": loc.Query().Get("nonce")})
	return x.get("/oauth/callback?" + url.Values{"code": {code}, "state": {loc.Query().Get("state")}}.Encode())
}

// The scopes a client was registered for bind every entrance.
func TestAnUnregisteredScopeIsRefusedAtEveryEntrance(t *testing.T) {
	x := newExternalHarness(t)
	const bad = "openid not.registered"
	w := x.ssoWithScope(bad, "nobody", "nobody@example.test")
	if loc, _ := url.Parse(w.Header().Get("Location")); loc.Query().Get("error") != ErrorInvalidScope {
		t.Errorf("single sign-on: %d %q", w.Code, w.Header().Get("Location"))
	}
	start := func(scope string) (int, map[string]interface{}) {
		return x.post("/oauth/native/login-init", "", map[string]string{"client_id": "admin-console",
			"redirect_uri": "http://localhost:3000/login", "scope": scope, "code_challenge": pwlessChallenge})
	}
	if status, out := start(bad); status != 400 || out["error"] != ErrorInvalidScope {
		t.Errorf("the native start: %d %v", status, out)
	}
	if status, out := start("openid"); status != 200 {
		t.Errorf("the native start with a registered scope: %d %v", status, out)
	}
}

// Single sign-on shows the consent screen an application asks for, and the
// sign-in continues from it.
func TestSingleSignOnStopsForConsent(t *testing.T) {
	x := newExternalHarness(t)
	user, sub, _ := x.linkedUser("consent")
	x.exec(`UPDATE users SET idp_id = $1::uuid, external_user_id = $2 WHERE id = $3::uuid`, x.idp, sub, user)
	email := x.scalar(`SELECT email FROM users WHERE id = $1::uuid`, user)
	app := x.scalar(`SELECT id::text FROM applications WHERE client_id = 'admin-console'`)
	x.exec(`INSERT INTO application_sso_settings (application_id, require_consent) VALUES ($1::uuid, true)
		ON CONFLICT (application_id) DO UPDATE SET require_consent = true`, app)

	w := x.ssoWithScope("openid", sub, email)
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || loc.Path != "/login" || loc.Query().Get("resume") != "1" || x.codes(user) != 0 {
		t.Fatalf("want the login page with resume=1 and no code, got %d %q and %d codes", w.Code, w.Header().Get("Location"), x.codes(user))
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == gatecookie.SSO(true) || c.Name == gatecookie.SSO(false) {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("no browser session to resume from")
	}
	body, _ := json.Marshal(map[string]string{"login_session": loc.Query().Get("login_session")})
	req := httptest.NewRequest(http.MethodPost, "/oauth/login/resume", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(cookie)
	rw := httptest.NewRecorder()
	x.api.ServeHTTP(rw, req)
	var out map[string]interface{}
	_ = json.Unmarshal(rw.Body.Bytes(), &out)
	if rw.Code != 200 || out["consent_required"] != true {
		t.Fatalf("resume: %d %v, want the consent screen", rw.Code, out)
	}
	if status, out := x.post("/oauth/consent", "", map[string]interface{}{"consent_session": out["consent_session"], "approve": true}); status != 200 || out["redirect_url"] == nil {
		t.Fatalf("after consent: %d %v, want a code", status, out)
	}
	// Given once, it is not asked again.
	w = x.ssoWithScope("openid", sub, email)
	if loc, _ := url.Parse(w.Header().Get("Location")); loc.Query().Get("code") == "" {
		t.Errorf("the second sign-in: %d %q, want a code", w.Code, w.Header().Get("Location"))
	}
}

// The device gate of clientless access holds for every way in, not only for a
// password.
func TestAPasswordlessSignInAnswersToTheDeviceGate(t *testing.T) {
	x := newExternalHarness(t)
	user, _, _ := x.linkedUser("gate")
	x.issuer.riskService = risk.NewService(x.issuer.db, x.issuer.redis, zap.NewNop())
	x.issuer.config.BrowZerClientID = "clientless"
	needsMore := func(client string) (bool, int, string) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/oauth/passkey-finish", nil).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: middleware.DefaultOrgID}))
		return x.issuer.passwordlessNeedsMore(c, user, map[string]string{"client_id": client}, "hwk", true), w.Code, w.Body.String()
	}
	if more, _, body := needsMore("clientless"); more {
		t.Errorf("the gate is off, and it refused: %s", body)
	}
	x.issuer.config.RequireDeviceTrustForClientless = true
	if more, status, body := needsMore("clientless"); !more || status != http.StatusForbidden || !strings.Contains(body, "device_not_trusted") {
		t.Errorf("an untrusted device: more=%v %d %s", more, status, body)
	}
	if more, _, body := needsMore("admin-console"); more {
		t.Errorf("another application was gated: %s", body)
	}
	x.exec(`UPDATE known_devices SET trusted = true WHERE user_id = $1::uuid`, user)
	if more, _, body := needsMore("clientless"); more {
		t.Errorf("a trusted device was refused: %s", body)
	}
}

func TestARepeatedLogoutParameterIsRefused(t *testing.T) {
	x := newExternalHarness(t)
	if w := x.get("/oauth/logout?client_id=admin-console&client_id=other"); w.Code != http.StatusBadRequest {
		t.Errorf("client_id twice: %d", w.Code)
	}
	if w := x.get("/oauth/logout?client_id=admin-console"); w.Code == http.StatusBadRequest {
		t.Errorf("client_id once: %d %s", w.Code, w.Body)
	}
}
