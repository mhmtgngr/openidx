package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/common/orgctx"
)

func TestSignOutFromAnotherSiteAsksFirst(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc, db := ssoSetupDB(t)
	ctx := context.Background()
	sessionID, token := ssoSession(t, svc, db, ssoTestOrg, uuid.New().String(), time.Minute, time.Hour, false)

	send := func(method, cookie, site string, form url.Values) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		req := httptest.NewRequest(method, "/oauth/logout?id_token_hint=not-a-token&state=%3Cb%3E", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: gatecookie.SSO(true), Value: cookie})
		}
		c.Request = req.WithContext(orgctx.With(ctx, orgctx.Org{ID: ssoTestOrg}))
		svc.handleLogout(c)
		return w
	}
	revoked := func() (gone bool) {
		if err := db.Pool.QueryRow(ctx, `SELECT revoked FROM sessions WHERE id = $1`, sessionID).Scan(&gone); err != nil {
			t.Fatal(err)
		}
		return gone
	}

	for _, req := range []struct{ method, site string }{
		{http.MethodGet, ""}, {http.MethodGet, "cross-site"}, {http.MethodGet, "same-origin"},
		{http.MethodPost, "cross-site"}, {http.MethodPost, "same-site"},
	} {
		w := send(req.method, token, req.site, nil)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `id="logout-confirm"`) {
			t.Fatalf("%v: %d %s", req, w.Code, w.Body)
		}
		if !strings.Contains(w.Body.String(), `name="state" value="&lt;b&gt;"`) {
			t.Fatalf("the state is lost or unescaped: %s", w.Body)
		}
		if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal("the page can be framed")
		}
		if clearedSSOCookie(w) || revoked() {
			t.Fatalf("%v ended the session without a confirmation", req)
		}
	}

	// With no session there is nothing to protect, and nothing to ask.
	if w := send(http.MethodGet, "", "cross-site", nil); !strings.Contains(w.Body.String(), `"logged_out"`) {
		t.Fatalf("without a session: %s", w.Body)
	}

	w := send(http.MethodPost, token, "same-origin", url.Values{"confirmed": {"1"}})
	if !strings.Contains(w.Body.String(), "You are signed out") || !clearedSSOCookie(w) || !revoked() {
		t.Fatalf("the confirmed sign-out did not end the session: %d %s", w.Code, w.Body)
	}
}

// The hint has to name the person who is signed in.
func TestAnIDTokenOfTheSignedInPersonSkipsTheQuestion(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc, db := ssoSetupDB(t)
	userID := uuid.New().String()
	_, token := ssoSession(t, svc, db, ssoTestOrg, userID, time.Minute, time.Hour, false)
	for hint, want := range map[string]bool{userID: false, uuid.New().String(): true, "": true} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		req := httptest.NewRequest(http.MethodGet, "/oauth/logout", nil)
		req.AddCookie(&http.Cookie{Name: gatecookie.SSO(true), Value: token})
		c.Request = req.WithContext(orgctx.With(context.Background(), orgctx.Org{ID: ssoTestOrg}))
		if got := svc.logoutNeedsConfirmation(c, hint, false); got != want {
			t.Errorf("hint %q: asks = %v, want %v", hint, got, want)
		}
		if svc.logoutNeedsConfirmation(c, hint, true) {
			t.Error("a bearer token was asked")
		}
	}
}

func TestTheConfirmedSignOutGoesOnToTheApplication(t *testing.T) {
	svc := newLoginUITestService(t, "", plrClient("https://rp.example.test/signed-out"))
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	form := url.Values{"confirmed": {"1"}, "client_id": {plrClientID}, "state": {"s1"},
		"post_logout_redirect_uri": {"https://rp.example.test/signed-out"}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/logout", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	c.Request = req.WithContext(orgctx.With(context.Background(), orgctx.Org{ID: ssoTestOrg}))
	svc.handleLogout(c)
	const next = "https://rp.example.test/signed-out?state=s1"
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `content="0;url=`+next+`"`) || !strings.Contains(w.Body.String(), `href="`+next+`"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
