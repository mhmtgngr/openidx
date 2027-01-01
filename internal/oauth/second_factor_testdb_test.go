package oauth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/identity"
	"github.com/openidx/openidx/internal/risk"
)

// secondFactorFixture drives the sign-in handlers against the migrated schema,
// the real identity service and the real risk service.
type secondFactorFixture struct {
	*mfaGraceFixture
	router *gin.Engine
	// bearerSession is the session the caller's access token names.
	bearerSession string
}

const (
	sfRPID   = "login.example.test"
	sfOrigin = "https://login.example.test"
)

func newSecondFactorFixture(t *testing.T) *secondFactorFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	f := &secondFactorFixture{mfaGraceFixture: newMFAGraceFixture(t)}
	f.s.clients = NewPostgresOAuthClientStore(f.db)
	f.s.riskService = risk.NewService(f.db, f.s.redis, f.s.logger)
	f.s.config.WebAuthn = config.WebAuthnConfig{RPID: sfRPID, RPOrigins: []string{sfOrigin}, Timeout: 60}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.s.privateKey, f.s.publicKey = key, &key.PublicKey
	// No policy unless a case turns one on.
	f.policyEnabled(false)

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.org}))
		c.Set("user_id", c.GetHeader("X-Test-User"))
		c.Set("session_id", f.bearerSession)
		c.Next()
	})
	r.POST("/oauth/passwordless/phone/init", f.s.handlePasswordlessPhoneInit)
	r.POST("/oauth/passkey-begin", f.s.handlePasskeyBegin)
	r.POST("/oauth/passkey-finish", f.s.handlePasskeyFinish)
	r.POST("/oauth/mfa-webauthn-begin", f.s.handleMFAWebAuthnBegin)
	r.POST("/oauth/mfa-verify", f.s.handleMFAVerify)
	r.GET("/oauth/qr-login/poll", f.s.handleQRLoginPoll)
	r.POST("/oauth/force-login", f.s.handleForceLogin)
	r.POST("/oauth/login", f.s.handleLogin)
	r.POST("/oauth/stepup-challenge", f.s.handleStepUpChallenge)
	r.POST("/oauth/stepup-verify", f.s.stepUpKeyVerification(), f.s.handleStepUpVerify)
	f.router = r
	return f
}

func (f *secondFactorFixture) policyEnabled(on bool) {
	f.exec(`UPDATE mfa_policies SET enabled = $1 WHERE id = $2::uuid`, on, f.policy)
}

func (f *secondFactorFixture) post(path, userID string, body interface{}) (*httptest.ResponseRecorder, map[string]interface{}) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-User", userID)
	req.RemoteAddr = "203.0.113.7:4000"
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	out := map[string]interface{}{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func (f *secondFactorFixture) loginSession(extra map[string]string) string {
	f.t.Helper()
	params := map[string]string{
		"client_id": "admin-console", "redirect_uri": "https://app.example.test/callback",
		"scope": "openid", "state": "st-1",
	}
	for k, v := range extra {
		params[k] = v
	}
	ls := GenerateRandomToken(32)
	raw, _ := json.Marshal(params)
	if err := f.s.redis.Client.Set(context.Background(), "login_session:"+ls, raw, time.Minute).Err(); err != nil {
		f.t.Fatal(err)
	}
	return ls
}

// session is what the user's newest session records, or ok=false without one.
func (f *secondFactorFixture) session(u *identity.User) (id string, methods []string, stamped, ok bool) {
	f.t.Helper()
	err := f.db.Pool.QueryRow(context.Background(), `
		SELECT id::text, COALESCE(auth_methods, '{}'), mfa_verified_at IS NOT NULL FROM sessions
		 WHERE user_id = $1::uuid AND org_id = $2::uuid ORDER BY started_at DESC LIMIT 1`,
		u.ID, f.org).Scan(&id, &methods, &stamped)
	return id, methods, stamped, err == nil
}

// phone registers a phone that can prove itself, and returns its device id.
func (f *secondFactorFixture) phone(u *identity.User) string {
	f.t.Helper()
	var device string
	if err := f.db.Pool.QueryRow(context.Background(), `
		INSERT INTO mfa_push_devices (user_id, device_token, platform, device_name, enabled, org_id, last_seen_at, secret_hash)
		VALUES ($1::uuid, gen_random_uuid()::text, 'android', 'phone', true, $2::uuid, NOW(), repeat('0', 64)) RETURNING id::text`,
		u.ID, f.org).Scan(&device); err != nil {
		f.t.Fatalf("seed device: %v", err)
	}
	return device
}

// approvedPush is a push that device approved, by challenge id.
func (f *secondFactorFixture) approvedPush(u *identity.User, device string) string {
	f.t.Helper()
	var challenge string
	if err := f.db.Pool.QueryRow(context.Background(), `
		INSERT INTO mfa_push_challenges (user_id, device_id, challenge_code, status, expires_at, ip_address, user_agent, location, org_id, device_proven)
		VALUES ($1::uuid, $2::uuid, '42', 'approved', NOW() + interval '1 minute', '203.0.113.7', '', '', $3::uuid, true) RETURNING id::text`,
		u.ID, device, f.org).Scan(&challenge); err != nil {
		f.t.Fatalf("seed challenge: %v", err)
	}
	return challenge
}

// phoneSignIn runs a phone sign-in whose push is approved, and returns the
// answer to mfa-verify.
func (f *secondFactorFixture) phoneSignIn(u *identity.User, extra map[string]string) (*httptest.ResponseRecorder, map[string]interface{}) {
	f.t.Helper()
	return f.phoneSignInFrom(u, f.phone(u), f.loginSession(extra))
}

func (f *secondFactorFixture) phoneSignInFrom(u *identity.User, device, loginSession string) (*httptest.ResponseRecorder, map[string]interface{}) {
	f.t.Helper()
	w, body := f.post("/oauth/passwordless/phone/init", "", map[string]string{"username": u.UserName, "login_session": loginSession})
	mfaSession, _ := body["mfa_session"].(string)
	if w.Code != http.StatusOK || mfaSession == "" {
		f.t.Fatalf("phone init: %d %s", w.Code, w.Body)
	}
	return f.post("/oauth/mfa-verify", "", map[string]interface{}{
		"mfa_session": mfaSession, "code": f.approvedPush(u, device), "method": "push", "trust_browser": true})
}

func offeredMethods(body map[string]interface{}) []string {
	var out []string
	list, _ := body["mfa_methods"].([]interface{})
	for _, m := range list {
		s, _ := m.(string)
		out = append(out, s)
	}
	return out
}

func TestAPhoneSignInIsOneFactorAndAnswersToPolicy(t *testing.T) {
	f := newSecondFactorFixture(t)

	t.Run("with nothing asking for more it signs in, as one factor", func(t *testing.T) {
		u := f.user("phone-only")
		w, _ := f.phoneSignIn(u, nil)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "code=") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		_, methods, stamped, ok := f.session(u)
		if !ok || !slices.Equal(methods, []string{"swk"}) || stamped {
			t.Errorf("session amr %v, stamped %v: want [swk] and no mfa_verified_at", methods, stamped)
		}
		var trusted int
		_ = f.db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM trusted_browsers WHERE user_id = $1::uuid`, u.ID).Scan(&trusted)
		if trusted != 0 {
			t.Errorf("one factor remembered the browser")
		}
	})

	t.Run("an enrolled authenticator app is asked for, and the phone is not offered again", func(t *testing.T) {
		u := f.user("phone-totp", "totp")
		w, body := f.phoneSignIn(u, nil)
		if got := offeredMethods(body); w.Code != http.StatusOK || body["mfa_required"] != true ||
			!slices.Contains(got, "totp") || slices.Contains(got, "push") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		if _, _, _, ok := f.session(u); ok {
			t.Error("a session was opened before the second factor")
		}
	})

	t.Run("a policy that requires a second factor refuses the phone alone", func(t *testing.T) {
		f.policyEnabled(true)
		defer f.policyEnabled(false)
		u := f.user("phone-policy")
		w, _ := f.phoneSignIn(u, nil)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "mfa_required") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		if _, _, _, ok := f.session(u); ok {
			t.Error("the refused sign-in opened a session")
		}
	})

	t.Run("an application that asks for MFA is not satisfied by the same phone", func(t *testing.T) {
		u := f.user("phone-acr")
		w, _ := f.phoneSignIn(u, map[string]string{paramACRValues: ACRMFA})
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), errUnmetAuthnRequired) {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
	})

	t.Run("a blocked country is refused", func(t *testing.T) {
		geo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"country":"Nowhere","country_code":"ZZ","city":"x"}`))
		}))
		defer geo.Close()
		f.s.riskService.SetGeoIPService(geo.URL)
		ctx := context.Background()
		f.s.redis.Client.Set(ctx, "oauth:blocked_countries", `["ZZ"]`, time.Minute)
		defer f.s.redis.Client.Del(ctx, "oauth:blocked_countries")
		u := f.user("phone-blocked")
		w, _ := f.phoneSignIn(u, nil)
		if w.Code != http.StatusForbidden {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		if _, _, _, ok := f.session(u); ok {
			t.Error("the refused sign-in opened a session")
		}
	})
}

// sfKey is a software security key registered to a user.
type sfKey struct {
	f      *secondFactorFixture
	u      *identity.User
	key    *ecdsa.PrivateKey
	credID []byte
	count  byte
}

var b64url = base64.RawURLEncoding.EncodeToString

func (f *secondFactorFixture) securityKey(u *identity.User) *sfKey {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	pub, err := key.PublicKey.ECDH()
	if err != nil {
		f.t.Fatal(err)
	}
	point := pub.Bytes()
	cose := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	cose = append(cose, point[1:33]...)
	cose = append(cose, 0x22, 0x58, 0x20)
	cose = append(cose, point[33:65]...)
	credID := make([]byte, 16)
	_, _ = rand.Read(credID)
	f.exec(`INSERT INTO mfa_webauthn (user_id, credential_id, public_key, sign_count, aaguid, transports, name,
	                                  backup_eligible, backup_state, attestation_format, org_id)
	        VALUES ($1::uuid, $2, $3, 0, '', '{}', 'key', false, false, 'none', $4::uuid)`,
		u.ID, b64url(credID), b64url(cose), f.org)
	return &sfKey{f: f, u: u, key: key, credID: credID}
}

const (
	sfTouch    = 0x01
	sfVerified = 0x01 | 0x04
)

func (k *sfKey) assert(challenge string, flags byte) map[string]interface{} {
	k.f.t.Helper()
	k.count++
	rpHash := sha256.Sum256([]byte(sfRPID))
	authData := append(append([]byte{}, rpHash[:]...), flags, 0, 0, 0, k.count)
	clientData, _ := json.Marshal(map[string]interface{}{
		"type": "webauthn.get", "challenge": challenge, "origin": sfOrigin, "crossOrigin": false,
	})
	hash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(append([]byte{}, authData...), hash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.key, digest[:])
	if err != nil {
		k.f.t.Fatal(err)
	}
	handle := uuid.MustParse(k.u.ID)
	return map[string]interface{}{
		"id": b64url(k.credID), "rawId": b64url(k.credID), "type": "public-key",
		"response": map[string]interface{}{
			"clientDataJSON": b64url(clientData), "authenticatorData": b64url(authData),
			"signature": b64url(sig), "userHandle": b64url(handle[:]),
		},
	}
}

func challengeOf(body map[string]interface{}) (challenge, uv string) {
	pk, _ := body["publicKey"].(map[string]interface{})
	challenge, _ = pk["challenge"].(string)
	uv, _ = pk["userVerification"].(string)
	return challenge, uv
}

// signIn signs in with the key as the first factor.
func (k *sfKey) signIn(flags byte, extra map[string]string) (*httptest.ResponseRecorder, map[string]interface{}) {
	k.f.t.Helper()
	ls := k.f.loginSession(extra)
	_, body := k.f.post("/oauth/passkey-begin", "", map[string]string{"login_session": ls})
	challenge, _ := challengeOf(body)
	return k.f.post("/oauth/passkey-finish", "", map[string]interface{}{"login_session": ls, "credential": k.assert(challenge, flags)})
}

func TestASecurityKeyTouchedTwiceIsNotTwoFactors(t *testing.T) {
	f := newSecondFactorFixture(t)

	// secondTouch signs in with a touch to an application that asks for MFA,
	// then answers the challenge with the same key.
	secondTouch := func(name string, flags byte) (*identity.User, *httptest.ResponseRecorder) {
		u := f.user(name)
		k := f.securityKey(u)
		w, body := k.signIn(sfTouch, map[string]string{paramACRValues: ACRMFA})
		mfaSession, _ := body["mfa_session"].(string)
		if mfaSession == "" || !slices.Contains(offeredMethods(body), "webauthn") {
			t.Fatalf("sign-in answered %d: %s", w.Code, w.Body)
		}
		_, options := f.post("/oauth/mfa-webauthn-begin", "", map[string]string{"mfa_session": mfaSession})
		challenge, uv := challengeOf(options)
		if uv != "required" {
			t.Errorf("the ceremony asks for user verification %q, want required", uv)
		}
		code, _ := json.Marshal(k.assert(challenge, flags))
		w, _ = f.post("/oauth/mfa-verify", "", map[string]string{"mfa_session": mfaSession, "code": string(code), "method": "webauthn"})
		return u, w
	}

	t.Run("a second touch is refused", func(t *testing.T) {
		u, w := secondTouch("touch-touch", sfTouch)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		if _, methods, stamped, _ := f.session(u); stamped || slices.Contains(methods, "mfa") {
			t.Errorf("a session records %v after two touches", methods)
		}
	})

	t.Run("with the PIN or biometric the key is a second factor", func(t *testing.T) {
		u, w := secondTouch("touch-pin", sfVerified)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "code=") {
			t.Fatalf("answered %d: %s", w.Code, w.Body)
		}
		if _, methods, stamped, _ := f.session(u); !stamped || !slices.Equal(methods, []string{"hwk", "mfa"}) {
			t.Errorf("session amr %v, stamped %v: want [hwk mfa]", methods, stamped)
		}
	})

	t.Run("step-up", func(t *testing.T) {
		u := f.user("touch-stepup")
		k := f.securityKey(u)
		if w, _ := k.signIn(sfTouch, nil); w.Code != http.StatusOK {
			t.Fatalf("sign-in answered %d: %s", w.Code, w.Body)
		}
		sessionID, _, _, _ := f.session(u)
		var challengeID string
		if err := f.db.Pool.QueryRow(context.Background(), `
			INSERT INTO stepup_challenges (id, user_id, session_id, reason, status, created_at, expires_at, org_id)
			VALUES (gen_random_uuid(), $1, $2, 'test', 'pending', NOW(), NOW() + INTERVAL '5 minutes', $3)
			RETURNING id::text`, u.ID, sessionID, f.org).Scan(&challengeID); err != nil {
			t.Fatal(err)
		}
		stepUp := func(flags byte) *httptest.ResponseRecorder {
			options, err := f.s.identityService.BeginWebAuthnAuthentication(f.orgCtx, u.UserName)
			if err != nil {
				t.Fatal(err)
			}
			code, _ := json.Marshal(k.assert(b64url(options.Response.Challenge), flags))
			// The handler matches the challenge id whatever its case.
			w, _ := f.post("/oauth/stepup-verify", u.ID, map[string]string{
				"challenge_id": strings.ToUpper(challengeID), "method": "webauthn", "code": string(code)})
			return w
		}
		if w := stepUp(sfTouch); w.Code != http.StatusUnauthorized {
			t.Fatalf("a second touch answered %d: %s", w.Code, w.Body)
		}
		if _, _, stamped, _ := f.session(u); stamped {
			t.Fatal("a second touch stamped the session")
		}
		if w := stepUp(sfVerified); w.Code != http.StatusOK {
			t.Fatalf("with verification answered %d: %s", w.Code, w.Body)
		}
	})
}

// A clientless (BrowZer) code asks about the device wherever it is minted: here
// from a browser session opened through another client, the way no sign-in
// handler ever sees.
func TestClientlessDeviceTrustBindsAnExistingSession(t *testing.T) {
	f := newSecondFactorFixture(t)
	f.s.config.BrowZerClientID = "browzer-client"
	f.s.config.RequireDeviceTrustForClientless = true
	u := f.user("clientless")

	mint := func(clientID string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil).WithContext(f.orgCtx)
		c.Request.RemoteAddr = "203.0.113.7:4000"
		c.Request.Header.Set("User-Agent", "test browser")
		session, err := f.s.identityService.CreateSession(f.orgCtx, u.ID, "admin-console", "203.0.113.7", "test browser", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		cookieW := httptest.NewRecorder()
		cc, _ := gin.CreateTestContext(cookieW)
		cc.Request = c.Request
		f.s.setBrowserSessionCookie(cc, session.ID)
		for _, ck := range cookieW.Result().Cookies() {
			c.Request.AddCookie(ck)
		}
		if !f.s.authorizeFromBrowserSession(c, map[string]string{
			"client_id": clientID, "redirect_uri": "https://app.example.test/callback", "scope": "openid", "state": "s",
		}, authorizePrompt{}, 0, false) {
			t.Fatalf("the session was not used for %s", clientID)
		}
		c.Writer.WriteHeaderNow()
		return w
	}
	issued := func(w *httptest.ResponseRecorder) bool {
		return w.Code == http.StatusFound && strings.Contains(w.Header().Get("Location"), "code=")
	}

	if w := mint("browzer-client"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "device_not_trusted") {
		t.Fatalf("an untrusted device got %d %s %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	var pending int
	if err := f.db.Pool.QueryRow(context.Background(),
		`SELECT count(*) FROM device_trust_requests WHERE user_id = $1 AND org_id = $2 AND status = 'pending'`,
		u.ID, f.org).Scan(&pending); err != nil || pending != 1 {
		t.Errorf("approval requests filed: %d (%v), want 1", pending, err)
	}
	if w := mint("admin-console"); !issued(w) {
		t.Errorf("another client: %d %s", w.Code, w.Body)
	}
	f.s.config.RequireDeviceTrustForClientless = false
	if w := mint("browzer-client"); !issued(w) {
		t.Errorf("setting off: %d %s", w.Code, w.Body)
	}
	f.s.config.RequireDeviceTrustForClientless = true
	f.exec(`UPDATE known_devices SET trusted = true WHERE user_id = $1::uuid`, u.ID)
	if w := mint("browzer-client"); !issued(w) {
		t.Errorf("trusted device: %d %s", w.Code, w.Body)
	}
}
