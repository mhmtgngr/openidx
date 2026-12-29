package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/cmd/openidx/userclient"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// The openidx command against the real handlers, on the migrated schema, as
// the client migration v289 seeds: sign in on a random loopback port, ask who
// is signed in, refresh with rotation, sign out.
func TestTheCommandLineSignsInAgainstTheRealEndpoints(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "cli")
	const password = "Cli-signs-in-9!"
	if err := f.ids.SetPassword(f.orgCtx, user, password, false); err != nil {
		t.Fatalf("set password: %v", err)
	}

	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: sessionEndOrg}))
	})
	r.GET("/.well-known/openid-configuration", f.svc.handleDiscovery)
	r.GET("/oauth/authorize", f.svc.handleAuthorize)
	r.POST("/oauth/login", f.svc.handleLogin)
	r.POST("/oauth/token", f.svc.handleToken)
	r.GET("/oauth/userinfo", f.svc.handleUserInfo)
	r.POST("/oauth/revoke", f.svc.requireTokenEndpointClientAuth(), f.svc.handleRevoke)
	srv := httptest.NewServer(r)
	defer srv.Close()
	f.svc.issuer, f.cfg.OAuthIssuer = srv.URL, srv.URL

	// The person at the browser: the authorize request leads to the login
	// page, which posts the password and follows where it is sent.
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	browser := func(address string) error {
		resp, err := noFollow.Get(address)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		page, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || page.Query().Get("login_session") == "" {
			return fmt.Errorf("authorize answered %d %s", resp.StatusCode, body)
		}
		form, _ := json.Marshal(map[string]string{
			"username": "cli-" + f.suffix, "password": password, "login_session": page.Query().Get("login_session"),
		})
		resp, err = noFollow.Post(srv.URL+"/oauth/login", "application/json", bytes.NewReader(form))
		if err != nil {
			return err
		}
		body, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var answer struct {
			RedirectURL string `json:"redirect_url"`
		}
		if json.Unmarshal(body, &answer) != nil || !strings.HasPrefix(answer.RedirectURL, "http://127.0.0.1:") {
			return fmt.Errorf("login answered %d %s", resp.StatusCode, body)
		}
		resp, err = http.Get(answer.RedirectURL) // #nosec -- the command's loopback listener
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}

	store := userclient.Store{Dir: filepath.Join(t.TempDir(), "openidx")}
	notices := &bytes.Buffer{}
	c := userclient.New(store, notices)
	var refusal error
	c.OpenBrowser = func(address string) error {
		refusal = browser(address)
		return refusal
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Login(ctx, userclient.LoginOptions{Server: srv.URL}); err != nil {
		t.Fatalf("login: %v (browser: %v)", err, refusal)
	}

	session, err := store.Load()
	if err != nil || session.RefreshToken == "" {
		t.Fatalf("stored session: %v %v", session, err)
	}
	if claimsOf(t, session.AccessToken)[middleware.APIAccessClaim] != true {
		t.Error("the command's access token may not call the OpenIDX API")
	}
	who, err := c.WhoAmI(ctx)
	if err != nil || who.Subject != user {
		t.Fatalf("whoami: %+v %v", who, err)
	}

	first := session.RefreshToken
	session.ExpiresAt = time.Now().Add(-time.Minute)
	if err := store.Save(session); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WhoAmI(ctx); err != nil {
		t.Fatalf("whoami after expiry: %v", err)
	}
	session, err = store.Load()
	if err != nil || session.RefreshToken == first || !f.revokedOrUsed(t, first) {
		t.Fatalf("the refresh token was not rotated: %v", err)
	}

	// Sign out, then present what was on disk again: both tokens are dead.
	kept := *session
	if err := c.Logout(ctx); err != nil {
		t.Fatalf("logout: %v", err)
	}
	kept.ExpiresAt = time.Now().Add(time.Hour)
	if err := store.Save(&kept); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WhoAmI(ctx); !errors.Is(err, userclient.ErrNotSignedIn) {
		t.Fatalf("after logout: %v, want the sign-in refused", err)
	}

	// --fresh asks for a second factor whatever the sign-in policy says, so a
	// password alone, which signed this person in above, is not enough.
	fresh, stopFresh := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopFresh()
	if err := c.Login(fresh, userclient.LoginOptions{Server: srv.URL, Fresh: true}); err == nil {
		t.Fatal("--fresh signed in with a password alone")
	}
	if refusal == nil || !strings.Contains(refusal.Error(), errUnmetAuthnRequired) {
		t.Errorf("login --fresh: %v, want a second factor asked for", refusal)
	}

	// The any-port rule is the registration's: a client that registered no
	// loopback address is answered with an error, not a login page. The browser
	// cannot be sent back, so the command waits until it is stopped.
	short, stop := context.WithTimeout(context.Background(), 2*time.Second)
	defer stop()
	if err := c.Login(short, userclient.LoginOptions{Server: srv.URL, ClientID: f.clientID}); err == nil {
		t.Fatal("a client without the loopback redirect signed in")
	}
	if refusal == nil || !strings.Contains(refusal.Error(), "redirect_uri not registered") {
		t.Errorf("authorize: %v, want the redirect_uri refused", refusal)
	}
}

func (f *sessionEndFixture) revokedOrUsed(t *testing.T, tok string) bool {
	t.Helper()
	var done bool
	if err := f.db.Pool.QueryRow(context.Background(),
		`SELECT used_at IS NOT NULL OR revoked_at IS NOT NULL FROM oauth_refresh_tokens WHERE token = $1`, tok).Scan(&done); err != nil {
		t.Fatalf("read refresh token row: %v", err)
	}
	return done
}
