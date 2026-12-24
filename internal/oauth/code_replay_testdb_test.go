package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// A second use of an authorization code ends what the first one bought, for a
// caller who could have made the exchange, and for nobody else (RFC 6749 §4.1.2).
func TestACodeUsedTwiceEndsTheTokensItBought(t *testing.T) {
	for _, tc := range []struct {
		name, verifier, client string
		ends                   bool
	}{
		{"the same exchange again", "verifier", consoleClientID, true},
		{"without the PKCE verifier", "guess", consoleClientID, false},
		{"another client", "verifier", "somebody-else", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSessionEndFixture(t)
			user := f.seedUser(t, "replay")
			code, _ := f.consoleCode(t, user, "openid offline_access")
			form := func(client, verifier string) []string {
				return []string{"client_id", client, "grant_type", "authorization_code", "code", code,
					"code_verifier", verifier, "redirect_uri", consoleIssuer + "/login"}
			}
			w := f.consoleCall(t, "/oauth/console/token", "", ownOrigin, form(consoleClientID, "verifier")...)
			refresh := refreshCookie(w)
			var tok TokenResponse
			if err := json.Unmarshal(w.Body.Bytes(), &tok); err != nil || tok.AccessToken == "" || refresh == nil {
				t.Fatalf("exchange: %d %s", w.Code, w.Body)
			}
			if got := f.userinfo(t, "Bearer "+tok.AccessToken, nil); got.Code != http.StatusOK {
				t.Fatalf("userinfo before the replay: %d %s", got.Code, got.Body)
			}

			if w = f.consoleCall(t, "/oauth/token", "", nil, form(tc.client, tc.verifier)...); w.Code != http.StatusBadRequest {
				t.Fatalf("replay: %d %s, want 400", w.Code, w.Body)
			}

			want := http.StatusOK
			if tc.ends {
				want = http.StatusUnauthorized
			}
			if got := f.userinfo(t, "Bearer "+tok.AccessToken, nil); got.Code != want {
				t.Errorf("the access token after the replay: %d, want %d", got.Code, want)
			}
			w = f.consoleCall(t, "/oauth/console/token", refresh.Value, ownOrigin, "grant_type", "refresh_token")
			if (w.Code != http.StatusOK) != tc.ends {
				t.Errorf("the refresh token after the replay: %d %s, revoked should be %v", w.Code, w.Body, tc.ends)
			}
		})
	}
}

func (f *sessionEndFixture) userinfo(t *testing.T, authorization string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	r := gin.New()
	r.POST("/oauth/userinfo", f.svc.handleUserInfo)
	req := httptest.NewRequest(http.MethodPost, "/oauth/userinfo", strings.NewReader(form.Encode())).WithContext(f.orgCtx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// UserInfo takes the token in a POSTed form as well (RFC 6750 §2.2), and
// refuses a request that carries it both ways (§2).
func TestUserInfoTakesTheTokenFromAPostedForm(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "form")
	code, _ := f.consoleCode(t, user, "openid")
	w := f.consoleCall(t, "/oauth/token", "", nil, "grant_type", "authorization_code", "code", code,
		"code_verifier", "verifier", "redirect_uri", consoleIssuer+"/login")
	var tok TokenResponse
	if err := json.Unmarshal(w.Body.Bytes(), &tok); err != nil || tok.AccessToken == "" {
		t.Fatalf("exchange: %d %s", w.Code, w.Body)
	}
	if got := f.userinfo(t, "", url.Values{"access_token": {tok.AccessToken}}); got.Code != http.StatusOK || !strings.Contains(got.Body.String(), `"sub"`) {
		t.Errorf("token in the form: %d %s", got.Code, got.Body)
	}
	if got := f.userinfo(t, "", url.Values{"access_token": {"not-a-token"}}); got.Code != http.StatusUnauthorized {
		t.Errorf("a wrong token in the form: %d, want 401", got.Code)
	}
	if got := f.userinfo(t, "Bearer "+tok.AccessToken, url.Values{"access_token": {tok.AccessToken}}); got.Code != http.StatusBadRequest {
		t.Errorf("the token both ways: %d, want 400", got.Code)
	}

	// Never from the address: it is written to logs and to browser history.
	r := gin.New()
	r.GET("/oauth/userinfo", f.svc.handleUserInfo)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/userinfo?access_token="+tok.AccessToken, nil).WithContext(f.orgCtx))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("token in the address: %d, want 401", rec.Code)
	}
}
