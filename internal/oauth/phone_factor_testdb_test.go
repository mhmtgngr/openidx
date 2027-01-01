package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/identity"
)

// qrSignIn runs a QR sign-in the user's phone approved.
func (f *secondFactorFixture) qrSignIn(u *identity.User, extra map[string]string) (*httptest.ResponseRecorder, map[string]interface{}) {
	f.t.Helper()
	token, ls := GenerateRandomToken(32), f.loginSession(extra)
	f.exec(`INSERT INTO qr_login_sessions (id, session_token, qr_code_data, status, user_id, ip_address, created_at, expires_at, approved_at, org_id)
		VALUES (gen_random_uuid(), $1, '{}', 'approved', $2::uuid, '203.0.113.9', NOW(), NOW() + interval '5 minutes', NOW(), $3::uuid)`,
		token, u.ID, f.org)
	f.s.redis.Client.Set(context.Background(), "qr_oauth:"+token, ls, time.Minute)
	req := httptest.NewRequest(http.MethodGet, "/oauth/qr-login/poll?"+url.Values{"session_token": {token}, "login_session": {ls}}.Encode(), nil)
	req.RemoteAddr = "203.0.113.7:4000"
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	out := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

// fromSession asks for a code for an application that requires MFA, from the
// browser session id.
func (f *secondFactorFixture) fromSession(id string) (*httptest.ResponseRecorder, url.Values) {
	f.t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil).WithContext(f.orgCtx)
	f.s.acrGateAllows(c, map[string]string{
		"client_id": "admin-console", "redirect_uri": "https://app.example.test/callback",
		"scope": "openid", "state": "s", paramACRValues: ACRMFA, "session_id": id,
	}, f.sessionUser(id), true)
	c.Writer.WriteHeaderNow()
	loc, _ := url.Parse(w.Header().Get("Location"))
	return w, loc.Query()
}

func (f *secondFactorFixture) sessionUser(id string) string {
	f.t.Helper()
	var user string
	if err := f.db.Pool.QueryRow(context.Background(), `SELECT user_id::text FROM sessions WHERE id = $1::uuid`, id).Scan(&user); err != nil {
		f.t.Fatal(err)
	}
	return user
}

func TestAPhoneOnlySessionDoesNotStepUpByPush(t *testing.T) {
	f := newSecondFactorFixture(t)
	stepUp := func(u *identity.User, device string) (offered []interface{}, w *httptest.ResponseRecorder, stamped bool) {
		t.Helper()
		f.bearerSession, _, _, _ = f.session(u)
		_, body := f.post("/oauth/stepup-challenge", u.ID, map[string]string{})
		id, _ := body["challenge_id"].(string)
		offered, _ = body["available_methods"].([]interface{})
		w, _ = f.post("/oauth/stepup-verify", u.ID, map[string]string{"challenge_id": id, "method": "push", "code": f.approvedPush(u, device)})
		_, _, stamped, _ = f.session(u)
		return offered, w, stamped
	}

	t.Run("a phone session", func(t *testing.T) {
		u := f.user("stepup-phone")
		device := f.phone(u)
		if w, _ := f.phoneSignInFrom(u, device, f.loginSession(nil)); !strings.Contains(w.Body.String(), "code=") {
			t.Fatalf("sign-in answered %d: %s", w.Code, w.Body)
		}
		offered, w, stamped := stepUp(u, device)
		if slices.Contains(offered, interface{}("push")) {
			t.Errorf("push is offered: %v", offered)
		}
		if w.Code != http.StatusUnauthorized || stamped {
			t.Errorf("a second push answered %d (stamped %v): %s", w.Code, stamped, w.Body)
		}
	})

	t.Run("a QR session, signed in before the phone was registered for push", func(t *testing.T) {
		u := f.user("stepup-qr")
		if w, _ := f.qrSignIn(u, nil); !strings.Contains(w.Body.String(), "code=") {
			t.Fatalf("sign-in answered %d: %s", w.Code, w.Body)
		}
		offered, w, stamped := stepUp(u, f.phone(u))
		if len(offered) != 0 || w.Code != http.StatusUnauthorized || stamped {
			t.Errorf("offered %v, answered %d (stamped %v): %s", offered, w.Code, stamped, w.Body)
		}
	})

	t.Run("a password session steps up by push", func(t *testing.T) {
		u := f.user("stepup-pwd")
		session, err := f.s.identityService.CreateSession(f.orgCtx, u.ID, "admin-console", "203.0.113.7", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		f.s.recordSessionAuthMethods(f.orgCtx, session.ID, []string{"pwd"})
		offered, w, stamped := stepUp(u, f.phone(u))
		if !slices.Contains(offered, interface{}("push")) || w.Code != http.StatusOK || !stamped {
			t.Errorf("offered %v, answered %d (stamped %v): %s", offered, w.Code, stamped, w.Body)
		}
	})
}

func TestAQRSignInIsRecordedAsThePhone(t *testing.T) {
	f := newSecondFactorFixture(t)
	wantPhoneOnly := func(t *testing.T, u *identity.User) string {
		t.Helper()
		id, methods, stamped, ok := f.session(u)
		if !ok || !slices.Equal(methods, []string{"swk"}) || stamped {
			t.Fatalf("session amr %v, stamped %v: want [swk] and no mfa_verified_at", methods, stamped)
		}
		return id
	}

	t.Run("at sign-in the same phone's push is not offered", func(t *testing.T) {
		u := f.user("qr-push", "totp")
		f.phone(u)
		w, body := f.qrSignIn(u, nil)
		if got := offeredMethods(body); w.Code != http.StatusOK || !slices.Contains(got, "totp") || slices.Contains(got, "push") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
	})

	t.Run("with push alone, a policy that asks for MFA refuses it", func(t *testing.T) {
		f.policyEnabled(true)
		defer f.policyEnabled(false)
		u := f.user("qr-push-only")
		f.phone(u)
		if w, _ := f.qrSignIn(u, nil); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "mfa_required") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
	})

	t.Run("its session asks another factor for an application that wants MFA", func(t *testing.T) {
		u := f.user("qr-acr")
		if w, _ := f.qrSignIn(u, nil); !strings.Contains(w.Body.String(), "code=") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		id := wantPhoneOnly(t, u)
		f.phone(u)
		if w, q := f.fromSession(id); q.Get("error") != errUnmetAuthnRequired {
			t.Fatalf("with push alone: %d %s", w.Code, w.Header().Get("Location"))
		}
		f.exec(`INSERT INTO mfa_totp (user_id, secret, enabled, enrolled_at, org_id) VALUES ($1::uuid, 'JBSWY3DPEHPK3PXP', true, NOW(), $2::uuid)`, u.ID, f.org)
		w, q := f.fromSession(id)
		if q.Get("mfa_methods") != "totp" {
			t.Fatalf("with an authenticator app: %d %s", w.Code, w.Header().Get("Location"))
		}
		raw, _ := f.s.redis.Client.Get(context.Background(), "mfa_session:"+q.Get("mfa_session")).Result()
		if !strings.Contains(raw, `"first_factor":"swk"`) {
			t.Errorf("the challenge does not carry the phone as the first factor: %s", raw)
		}
	})

	t.Run("held for the session limit", func(t *testing.T) {
		var app string
		ctx := context.Background()
		if err := f.db.Pool.QueryRow(ctx, `SELECT id::text FROM applications WHERE client_id = 'admin-console' AND org_id = $1::uuid`, f.org).Scan(&app); err != nil {
			if err := f.db.Pool.QueryRow(ctx, `INSERT INTO applications (client_id, name, type, enabled, org_id)
				VALUES ('admin-console', 'console', 'web', true, $1::uuid) RETURNING id::text`, f.org).Scan(&app); err != nil {
				t.Fatal(err)
			}
		}
		f.exec(`DELETE FROM application_sso_settings WHERE application_id = $1::uuid`, app)
		f.exec(`INSERT INTO application_sso_settings (application_id, max_concurrent_sessions, concurrent_session_strategy)
			VALUES ($1::uuid, 1, 'prompt_user')`, app)
		u := f.user("qr-held")
		old, err := f.s.identityService.CreateSession(f.orgCtx, u.ID, "admin-console", "203.0.113.7", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		w, body := f.qrSignIn(u, nil)
		if body["concurrent_limit_reached"] != true {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		w, _ = f.post("/oauth/force-login", "", map[string]interface{}{"terminate_session_id": old.ID, "login_session": body["login_session"]})
		if !strings.Contains(w.Body.String(), "code=") {
			t.Fatalf("force-login answered %d: %s", w.Code, w.Body)
		}
		wantPhoneOnly(t, u)
	})
}

func TestARefusedPhoneSignInKeepsTheLoginSession(t *testing.T) {
	f := newSecondFactorFixture(t)
	alive := func(ls string) bool {
		return f.s.redis.Client.Exists(context.Background(), "login_session:"+ls).Val() == 1
	}
	password := func(t *testing.T, u *identity.User, ls string) map[string]interface{} {
		t.Helper()
		w, body := f.post("/oauth/login", "", map[string]string{"username": u.UserName, "password": mfaGracePassword, "login_session": ls})
		if w.Code != http.StatusOK {
			t.Fatalf("the password answered %d: %s", w.Code, w.Body)
		}
		return body
	}

	t.Run("refused by policy", func(t *testing.T) {
		f.policyEnabled(true)
		defer f.policyEnabled(false)
		u := f.user("refused-policy")
		ls := f.loginSession(nil)
		if w, _ := f.phoneSignInFrom(u, f.phone(u), ls); w.Code != http.StatusForbidden {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		if got := offeredMethods(password(t, u, ls)); !slices.Contains(got, "push") {
			t.Errorf("after the password the phone is a second factor; offered %v", got)
		}
	})

	t.Run("refused by the application", func(t *testing.T) {
		u := f.user("refused-acr")
		ls := f.loginSession(map[string]string{paramACRValues: ACRMFA})
		if w, _ := f.phoneSignInFrom(u, f.phone(u), ls); w.Code != http.StatusForbidden {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		password(t, u, ls)
	})

	t.Run("a completed sign-in spends it", func(t *testing.T) {
		u := f.user("phone-completed")
		ls := f.loginSession(nil)
		w, _ := f.phoneSignInFrom(u, f.phone(u), ls)
		if !strings.Contains(w.Body.String(), "code=") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), ls) || alive(ls) {
			t.Error("the login session outlived the sign-in")
		}
	})
}

// The device grant asks nothing about the device or the assignment, so the
// shared clientless client gets neither a code nor a token from it. A client
// registered without the grant type keeps working: it is only reported.
func TestTheDeviceGrantRefusesTheClientlessClient(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "device-clientless")
	send := func(handler gin.HandlerFunc, form url.Values) (int, map[string]interface{}) {
		t.Helper()
		form.Set("client_id", f.clientID)
		form.Set("client_secret", f.secret)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		c.Request = req.WithContext(f.orgCtx)
		handler(c)
		body := map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	redeem := func(name string) (int, map[string]interface{}) {
		t.Helper()
		code := "dg-" + name + "-" + f.suffix
		if _, err := f.db.Pool.Exec(f.orgCtx, `
			INSERT INTO oauth_device_codes (device_code_hash, user_code, client_id, scope, state, user_id, org_id, interval_secs, expires_at)
			VALUES ($1, $2, $3, 'openid', 'approved', $4::uuid, $5::uuid, 5, NOW() + interval '10 minutes')`,
			hashDeviceCode(code), hashDeviceCode(code)[:8], f.clientID, user, sessionEndOrg); err != nil {
			t.Fatal(err)
		}
		return send(f.svc.handleDeviceCodeGrant, url.Values{"grant_type": {grantTypeDeviceCode}, "device_code": {code}})
	}

	client, err := f.svc.GetClient(f.orgCtx, f.clientID)
	if err != nil || contains(client.GrantTypes, grantTypeDeviceCode) {
		t.Fatalf("the fixture's client: %+v %v, want one without the grant type", client, err)
	}
	if code, body := send(f.svc.handleDeviceAuthorization, url.Values{}); code != 200 || body["device_code"] == nil {
		t.Errorf("an ordinary client asking for a code: %d %v", code, body)
	}
	if code, body := redeem("plain"); code != 200 || body["access_token"] == nil {
		t.Errorf("an ordinary client redeeming one: %d %v", code, body)
	}

	f.svc.config.BrowZerClientID = f.clientID
	if code, body := send(f.svc.handleDeviceAuthorization, url.Values{}); code != 400 || body["error"] != ErrorUnauthorizedClient {
		t.Errorf("the clientless client asking for a code: %d %v", code, body)
	}
	if code, body := redeem("clientless"); code != 400 || body["error"] != ErrorUnauthorizedClient {
		t.Errorf("the clientless client redeeming one: %d %v", code, body)
	}
}
