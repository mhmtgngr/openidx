package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/gatecookie"
)

// TestASessionIsBoundToItsAddress: "Bind sessions to IP address" was saved and
// shown, and nothing read it. httptest requests come from 192.0.2.1.
func TestASessionIsBoundToItsAddress(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "bound")
	bind := func(on bool) {
		t.Helper()
		value := `{"security":{"bind_session_to_ip":` + map[bool]string{true: "true", false: "false"}[on] + `}}`
		if _, err := f.db.Pool.Exec(context.Background(), `
			INSERT INTO system_settings (key, value) VALUES ('system', $1::jsonb)
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, value); err != nil {
			t.Fatal(err)
		}
	}
	client := func(kind string, lifetime, family int) string {
		t.Helper()
		id := kind + "-" + f.suffix
		if _, err := f.db.Pool.Exec(context.Background(), `
			INSERT INTO oauth_clients (client_id, client_secret, name, type, allow_refresh_token,
			                           refresh_token_lifetime, refresh_token_max_lifetime, org_id)
			VALUES ($1, '', $1, $2, true, $3, $4, $5::uuid)`,
			id, strings.TrimPrefix(kind, "native-"), lifetime, family, sessionEndOrg); err != nil {
			t.Fatal(err)
		}
		return id
	}
	browser := client("public", 86400, 0)
	native := client("native-public", 86400, 864000)

	// refresh signs in at address and refreshes from 192.0.2.1.
	refresh := func(clientID, secret, address string) (int, string) {
		t.Helper()
		sess, err := f.ids.CreateSession(f.orgCtx, user, clientID, address, "test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		tok := "rt-" + sess.ID
		if err := f.svc.CreateRefreshToken(f.orgCtx, &RefreshToken{Token: tok, ClientID: clientID, UserID: user,
			Scope: "openid", SessionID: sess.ID, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		form := creds(clientID, secret, "grant_type", "refresh_token", "refresh_token", tok)
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		c.Request = req.WithContext(f.orgCtx)
		f.svc.handleRefreshTokenGrant(c)
		var body map[string]interface{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != http.StatusOK && f.revokedInDB(t, tok) {
			t.Error("a refused address revoked the token: a thief could sign the person out")
		}
		why, _ := body["error_description"].(string)
		return w.Code, why
	}
	// usable reports whether the browser's cookie still signs in to clientID.
	usable := func(address string) bool {
		t.Helper()
		sess, err := f.ids.CreateSession(f.orgCtx, user, browser, address, "test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		tok := GenerateRandomToken(32)
		f.rc.Client.Set(context.Background(), ssoRedisPrefix+tok, sess.ID, time.Hour)
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize", nil)
		req.AddCookie(&http.Cookie{Name: gatecookie.SSO(true), Value: tok})
		c.Request = req.WithContext(f.orgCtx)
		got, ok, err := f.svc.resolveBrowserSession(f.orgCtx, tok)
		if err != nil || !ok {
			t.Fatalf("resolve: %v %v", ok, err)
		}
		return f.svc.addressAllowed(c, browser, got.ID, got.UserID, got.IPAddress)
	}

	bind(true)
	if code, why := refresh(browser, "", "203.0.113.9"); code != http.StatusBadRequest || why != "session_address_changed" {
		t.Errorf("a refresh from another address: %d %q", code, why)
	}
	if usable("203.0.113.9") {
		t.Error("the session cookie was accepted from another address")
	}
	for name, try := range map[string][3]string{
		"the same address":                      {browser, "", "192.0.2.1"},
		"a session with no address":             {browser, "", ""},
		"a phone or desktop app that moved":     {native, "", "203.0.113.9"},
		"an application refreshing from a host": {f.clientID, f.secret, "203.0.113.9"},
	} {
		if code, why := refresh(try[0], try[1], try[2]); code != http.StatusOK {
			t.Errorf("%s: %d %q", name, code, why)
		}
	}
	if !usable("192.0.2.1") {
		t.Error("the session cookie was refused at its own address")
	}

	bind(false)
	if code, why := refresh(browser, "", "203.0.113.9"); code != http.StatusOK {
		t.Errorf("with the setting off: %d %q", code, why)
	}
	if !usable("203.0.113.9") {
		t.Error("with the setting off the cookie was refused")
	}
}
