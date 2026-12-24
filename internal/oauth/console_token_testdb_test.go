package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/gatecookie"
)

const consoleIssuer = "https://session-end.test"

// consoleCall sends form to path through the routes the console uses.
func (f *sessionEndFixture) consoleCall(t *testing.T, path, cookie string, headers map[string]string, form ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.POST("/oauth/token", f.svc.handleToken)
	r.POST("/oauth/console/token", f.svc.handleConsoleToken)
	r.POST("/oauth/logout", f.svc.handleLogout)
	v := url.Values{"client_id": {consoleClientID}}
	for i := 0; i+1 < len(form); i += 2 {
		v.Set(form[i], form[i+1])
	}
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(v.Encode())).WithContext(f.orgCtx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, h := range headers {
		req.Header.Set(k, h)
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: gatecookie.ConsoleRefresh(true), Value: cookie})
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func refreshCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == gatecookie.ConsoleRefresh(true) {
			return c
		}
	}
	return nil
}

func (f *sessionEndFixture) consoleCode(t *testing.T, user, scope string) (code, sessionID string) {
	t.Helper()
	sess, err := f.ids.CreateSession(f.orgCtx, user, consoleClientID, "203.0.113.9", "browser", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	code = GenerateRandomToken(32)
	if err := f.svc.CreateAuthorizationCode(f.orgCtx, &AuthorizationCode{
		Code: code, ClientID: consoleClientID, UserID: user, RedirectURI: consoleIssuer + "/login", Scope: scope,
		CodeChallenge: "verifier", CodeChallengeMethod: "plain",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.rc.Client.Set(f.orgCtx, "authcode_session:"+code, sess.ID, time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	return code, sess.ID
}

var ownOrigin = map[string]string{"Origin": consoleIssuer}

// The console's refresh token is delivered where no script reads it, renews
// the access token from there, survives a renewal whose answer was lost, and
// ends with the sign-out.
func TestTheConsolesRefreshTokenIsOnlyEverInAnHttpOnlyCookie(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "console")
	code, _ := f.consoleCode(t, user, "openid profile email offline_access")
	exchange := []string{"grant_type", "authorization_code", "code", code, "code_verifier", "verifier", "redirect_uri", consoleIssuer + "/login"}
	w := f.consoleCall(t, "/oauth/console/token", "", ownOrigin, exchange...)
	if w.Code != http.StatusOK {
		t.Fatalf("exchange: %d %s", w.Code, w.Body)
	}
	c := refreshCookie(w)
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge <= 0 {
		t.Fatalf("refresh cookie: %+v", c)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["access_token"] == "" {
		t.Fatalf("body: %s", w.Body)
	}
	if _, there := body["refresh_token"]; there || strings.Contains(w.Body.String(), c.Value) {
		t.Error("the refresh token is in the body, where a script reads it")
	}

	// Twice with one cookie: two tabs, or a reload that lost the first answer.
	for i := range 2 {
		w = f.consoleCall(t, "/oauth/console/token", c.Value, ownOrigin, "grant_type", "refresh_token")
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "refresh_token") {
			t.Fatalf("renewal %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	// The token in the form is not looked at here.
	if w = f.consoleCall(t, "/oauth/console/token", "", ownOrigin, "grant_type", "refresh_token", "refresh_token", c.Value); w.Code != http.StatusNoContent {
		t.Errorf("renewal without the cookie: %d, want 204", w.Code)
	}

	w = f.consoleCall(t, "/oauth/logout", c.Value, ownOrigin)
	if gone := refreshCookie(w); gone == nil || gone.MaxAge >= 0 {
		t.Errorf("sign-out left the cookie: %+v", gone)
	}
	w = f.consoleCall(t, "/oauth/console/token", c.Value, ownOrigin, "grant_type", "refresh_token")
	if gone := refreshCookie(w); w.Code != http.StatusBadRequest || gone == nil || gone.MaxAge >= 0 {
		t.Errorf("after sign-out: %d %s, cookie %+v", w.Code, w.Body, gone)
	}
}

// The browser sends the cookie by itself, so a page elsewhere must not be able
// to use it.
func TestTheConsoleTokenEndpointRefusesOtherOrigins(t *testing.T) {
	f := newSessionEndFixture(t)
	f.cfg.CORSAllowedOrigins = "https://console.session-end.test"
	user := f.seedUser(t, "console")
	sess, err := f.ids.CreateSession(f.orgCtx, user, consoleClientID, "203.0.113.9", "browser", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok := GenerateRandomToken(32)
	if err := f.svc.CreateRefreshToken(f.orgCtx, &RefreshToken{Token: tok, ClientID: consoleClientID, UserID: user,
		Scope: "openid", SessionID: sess.ID, ExpiresAt: time.Now().Add(time.Hour), CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"the console", ownOrigin, http.StatusOK},
		{"the console, by fetch metadata", map[string]string{"Sec-Fetch-Site": "same-origin"}, http.StatusOK},
		{"a configured origin", map[string]string{"Origin": "https://console.session-end.test"}, http.StatusOK},
		{"another site", map[string]string{"Origin": "https://evil.test", "Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"a sibling host", map[string]string{"Origin": "https://app.session-end.test", "Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"the same host over http", map[string]string{"Origin": "http://session-end.test"}, http.StatusForbidden},
		{"an opaque origin", map[string]string{"Origin": "null"}, http.StatusForbidden},
		{"no origin", nil, http.StatusForbidden},
	} {
		w := f.consoleCall(t, "/oauth/console/token", tok, tc.headers, "grant_type", "refresh_token")
		if w.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, w.Code, w.Body, tc.want)
		}
	}
	// Only a public client that may call OpenIDX's own APIs.
	if w := f.consoleCall(t, "/oauth/console/token", tok, ownOrigin, "grant_type", "refresh_token", "client_id", f.clientID); w.Code != http.StatusBadRequest {
		t.Errorf("a confidential client: %d, want 400", w.Code)
	}
}

// At the public token endpoint the refresh token would be in the body, so a
// script that got a code issued to the console could keep it.
func TestTheTokenEndpointGivesTheConsoleNoRefreshToken(t *testing.T) {
	f := newSessionEndFixture(t)
	code, _ := f.consoleCode(t, f.seedUser(t, "console"), "openid offline_access")
	w := f.consoleCall(t, "/oauth/token", "", nil, "grant_type", "authorization_code", "code", code,
		"code_verifier", "verifier", "redirect_uri", consoleIssuer+"/login")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "refresh_token") || refreshCookie(w) != nil {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
