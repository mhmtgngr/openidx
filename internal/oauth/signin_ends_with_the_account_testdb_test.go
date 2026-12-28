package oauth

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func (f *sessionEndFixture) mintCode(t *testing.T, client, user, challenge string) (string, error) {
	t.Helper()
	code := GenerateRandomToken(32)
	return code, f.svc.CreateAuthorizationCode(f.orgCtx, &AuthorizationCode{
		Code: code, ClientID: client, UserID: user, RedirectURI: "https://app.test/cb", Scope: "openid",
		CodeChallenge: challenge, CodeChallengeMethod: "plain",
	})
}

func (f *sessionEndFixture) redeem(t *testing.T, client, secret, code, verifier string) (int, string) {
	t.Helper()
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {client}, "code": {code}, "redirect_uri": {"https://app.test/cb"}}
	if secret != "" {
		form.Set("client_secret", secret)
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.Request = req.WithContext(f.orgCtx)
	f.svc.handleAuthorizationCodeGrant(c)
	return w.Code, w.Body.String()
}

func (f *sessionEndFixture) setEnabled(t *testing.T, user string, on bool) {
	t.Helper()
	if _, err := f.db.Pool.Exec(f.orgCtx, `UPDATE users SET enabled = $2 WHERE id = $1`, user, on); err != nil {
		t.Fatal(err)
	}
}

// A disabled account gets no code, whatever vouched for it, and a code it got
// before buys nothing.
func TestADisabledAccountCannotFinishASignIn(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "leaver")

	before, err := f.mintCode(t, f.clientID, user, "")
	if err != nil {
		t.Fatal(err)
	}
	f.setEnabled(t, user, false)

	if _, err := f.mintCode(t, f.clientID, user, ""); !errors.Is(err, errUserInactive) {
		t.Errorf("a code for a disabled account: %v", err)
	}
	if status, body := f.redeem(t, f.clientID, f.secret, before, ""); status != 400 || !strings.Contains(body, "user_inactive") {
		t.Errorf("a code from before the account was disabled: %d %s", status, body)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	writeServerOrUnavailable(c, errUserInactive)
	if w.Code != http.StatusForbidden {
		t.Errorf("the refusal is answered with %d, want 403", w.Code)
	}

	f.setEnabled(t, user, true)
	again, err := f.mintCode(t, f.clientID, user, "")
	if err != nil {
		t.Fatal(err)
	}
	if status, body := f.redeem(t, f.clientID, f.secret, again, ""); status != 200 {
		t.Errorf("enabled again: %d %s", status, body)
	}
}

// The console calls its application types web, native and service. A client
// that holds a secret proves itself with it, or with PKCE; a bare code is not
// enough.
func TestACodeNeedsTheClientsSecretOrPKCE(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "code")
	for _, typ := range []string{"web", "service", "confidential", "native", "public"} {
		id := typ + "-" + f.suffix
		if _, err := f.db.Pool.Exec(f.orgCtx, `
			INSERT INTO oauth_clients (client_id, client_secret, name, type, org_id)
			VALUES ($1, 'right', $1, $2, $3::uuid)`, id, typ, sessionEndOrg); err != nil {
			t.Fatal(err)
		}
		holdsSecret := typ == "web" || typ == "service" || typ == "confidential"
		for _, tc := range []struct {
			name, secret, verifier string
			want                   bool
		}{
			{"secret", "right", "", typ != "public"},
			{"nothing", "", "", typ == "native"},
			{"wrong secret", "wrong", "", typ == "native"},
			{"PKCE", "", "verifier", typ != "confidential"},
			{"PKCE and a wrong secret", "wrong", "verifier", !holdsSecret},
			{"PKCE and the secret", "right", "verifier", true},
		} {
			code, err := f.mintCode(t, id, user, tc.verifier)
			if err != nil {
				t.Fatal(err)
			}
			status, body := f.redeem(t, id, tc.secret, code, tc.verifier)
			if (status == 200) != tc.want {
				t.Errorf("%s client with %s: %d %s", typ, tc.name, status, body)
			}
		}
	}
	if (&OAuthClient{Type: "web", ClientSecret: "right"}).secretAccepted("") {
		t.Error("the device grant takes a web client without its secret")
	}
	if (&OAuthClient{Type: "confidential"}).secretAccepted("") {
		t.Error("a confidential client with no secret stored is accepted without one")
	}
}

// One approval on the phone signs in one browser.
func TestAnApprovedQRSignInIsSpentOnce(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "qr")
	// drawnFor is the sign-in the code was drawn for; "" draws it for the one
	// that polls.
	poll := func(token, drawnFor string) int {
		login := GenerateRandomToken(32)
		if drawnFor == "" {
			drawnFor = login
		}
		f.rc.Client.Set(f.orgCtx, "qr_oauth:"+token, drawnFor, time.Minute)
		params, _ := json.Marshal(map[string]string{"client_id": f.clientID, "redirect_uri": "https://app.test/cb", "scope": "openid", "consent_granted": "true"})
		f.rc.Client.Set(f.orgCtx, "login_session:"+login, params, time.Minute)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		q := url.Values{"session_token": {token}, "login_session": {login}}
		c.Request = httptest.NewRequest(http.MethodGet, "/oauth/qr-login/poll?"+q.Encode(), nil).WithContext(f.orgCtx)
		f.svc.handleQRLoginPoll(c)
		if w.Code == 200 && !strings.Contains(w.Body.String(), "code=") {
			t.Logf("200 without a code: %s", w.Body.String())
			return 0
		}
		return w.Code
	}
	approved := func(expires string) string {
		token := GenerateRandomToken(32)
		if _, err := f.db.Pool.Exec(f.orgCtx, `
			INSERT INTO qr_login_sessions (id, session_token, qr_code_data, status, user_id, ip_address, created_at, expires_at, approved_at, org_id)
			VALUES (gen_random_uuid(), $1, '{}', 'approved', $2::uuid, '203.0.113.9', NOW(), NOW() + $3::interval, NOW(), $4::uuid)`,
			token, user, expires, sessionEndOrg); err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := approved("5 minutes")
	// Somebody who photographed the code polls with a sign-in of their own.
	if got := poll(token, GenerateRandomToken(32)); got != http.StatusNotFound {
		t.Errorf("another sign-in polling the code: %d, want 404", got)
	}
	if got := poll(token, ""); got != 200 {
		t.Fatalf("the approved sign-in: %d", got)
	}
	if got := poll(token, ""); got == 200 {
		t.Error("the same approval signed in a second browser")
	}
	if got := poll(approved("-1 minute"), ""); got == 200 {
		t.Error("an approval was used after its time was over")
	}
}

func TestASAMLMessageIsBoundedOnceInflated(t *testing.T) {
	pack := func(n int) string {
		var buf bytes.Buffer
		w, _ := flate.NewWriter(&buf, flate.BestCompression)
		_, _ = w.Write(bytes.Repeat([]byte("a"), n))
		_ = w.Close()
		return base64.StdEncoding.EncodeToString(buf.Bytes())
	}
	if out, err := inflateAndDecode(pack(maxSAMLMessage)); err != nil || len(out) != maxSAMLMessage {
		t.Errorf("a message at the limit: %d bytes, %v", len(out), err)
	}
	if _, err := inflateAndDecode(pack(maxSAMLMessage + 1)); !errors.Is(err, errSAMLMessageTooLarge) {
		t.Errorf("a message over the limit: %v", err)
	}
}
