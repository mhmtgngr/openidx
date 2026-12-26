package oauth

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// Every function that creates a session asks for the limit first.
func TestEverySignInAsksForTheSessionLimit(t *testing.T) {
	entries, _ := os.ReadDir(".")
	found := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			var create, asked token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch sel.Sel.Name {
				case "CreateSession":
					create = call.Pos()
				case "sessionLimitStops", "sessionLimitRedirects":
					asked = call.Pos()
				}
				return true
			})
			if create == token.NoPos {
				continue
			}
			found++
			if asked == token.NoPos || asked > create {
				t.Errorf("%s: %s creates a session without asking for the session limit", e.Name(), fn.Name.Name)
			}
		}
	}
	if found < 8 {
		t.Errorf("only %d functions that create a session were found", found)
	}
}

func TestTheSessionLimit(t *testing.T) {
	f := newSessionEndFixture(t)
	var app string
	if err := f.db.Pool.QueryRow(f.orgCtx, `INSERT INTO applications (client_id, name, type, enabled, org_id)
		VALUES ($1, $1, 'web', true, $2::uuid) RETURNING id::text`, f.clientID, sessionEndOrg).Scan(&app); err != nil {
		t.Fatal(err)
	}
	policy := func(max int, strategy string) {
		t.Helper()
		if _, err := f.db.Pool.Exec(f.orgCtx, `DELETE FROM application_sso_settings WHERE application_id = $1`, app); err != nil {
			t.Fatal(err)
		}
		if _, err := f.db.Pool.Exec(f.orgCtx, `INSERT INTO application_sso_settings (application_id, max_concurrent_sessions, concurrent_session_strategy)
			VALUES ($1, $2, $3)`, app, max, strategy); err != nil {
			t.Fatal(err)
		}
	}
	params := func() map[string]string {
		return map[string]string{"client_id": f.clientID, "redirect_uri": "https://app.example.test/callback", "scope": "openid", "state": "s"}
	}
	ctxFor := func(method, target string, body []byte, cookie string) (*gin.Context, *httptest.ResponseRecorder) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		r := httptest.NewRequest(method, target, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: f.svc.ssoCookieName(), Value: cookie})
		}
		c.Request = r.WithContext(f.orgCtx)
		return c, w
	}
	stops := func(user, cookie string, done finishedSignIn) (bool, int, map[string]interface{}) {
		c, w := ctxFor("POST", "/", nil, cookie)
		stopped := f.svc.sessionLimitStops(c, user, params(), done)
		out := map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return stopped, w.Code, out
	}
	live := func(id string) bool {
		ok, err := f.svc.sessionIsLive(f.orgCtx, id)
		return err == nil && ok
	}

	t.Run("deny_new", func(t *testing.T) {
		policy(2, "deny_new")
		u := f.seedUser(t, "deny")
		first, _ := f.newSession(t, u)
		if s, _, body := stops(u, "", finishedSignIn{}); s {
			t.Fatalf("stopped under the limit: %v", body)
		}
		f.newSession(t, u)
		if s, code, body := stops(u, "", finishedSignIn{}); !s || code != 403 || body["error"] != errSessionLimit {
			t.Fatalf("at the limit: stopped=%v %d %v", s, code, body)
		}
		// A step-up in a browser that is signed in already.
		cookie := GenerateRandomToken(32)
		f.mini.Set(ssoRedisPrefix+cookie, first)
		if s, _, body := stops(u, cookie, finishedSignIn{}); s {
			t.Errorf("signing in again in the same browser was stopped: %v", body)
		}
		other := f.seedUser(t, "deny-other")
		f.newSession(t, other)
		f.newSession(t, other)
		if s, _, _ := stops(other, cookie, finishedSignIn{}); !s {
			t.Errorf("another person's browser session let a sign-in past the limit")
		}

		c, w := ctxFor("GET", "/oauth/callback", nil, "")
		if !f.svc.sessionLimitRedirects(c, u, params(), finishedSignIn{}) || !strings.Contains(w.Header().Get("Location"), "error="+errSessionLimit) {
			t.Errorf("redirect sign-in: %d %s", w.Code, w.Header().Get("Location"))
		}
	})

	t.Run("terminate_oldest ends as many as it takes", func(t *testing.T) {
		policy(2, "terminate_oldest")
		u := f.seedUser(t, "oldest")
		var ids []string
		for range 4 {
			id, _ := f.newSession(t, u)
			ids = append(ids, id)
		}
		if s, _, body := stops(u, "", finishedSignIn{}); s {
			t.Fatalf("stopped: %v", body)
		}
		if got := []bool{live(ids[0]), live(ids[1]), live(ids[2]), live(ids[3])}; !slices.Equal(got, []bool{false, false, false, true}) {
			t.Errorf("live after the sign-in: %v, want only the newest", got)
		}
	})

	t.Run("prompt_user keeps what the sign-in proved", func(t *testing.T) {
		policy(1, "prompt_user")
		u := f.seedUser(t, "prompt")
		a, _ := f.newSession(t, u)
		b, _ := f.newSession(t, u)

		c, w := ctxFor("GET", "/oauth/callback", nil, "")
		if !f.svc.sessionLimitRedirects(c, u, params(), finishedSignIn{methods: []string{"pwd", "otp", "mfa"}, backupCodes: []string{"code-1"}}) {
			t.Fatal("not stopped")
		}
		loc, _ := url.Parse(w.Header().Get("Location"))
		held := loc.Query().Get("session_limit")
		c, w = ctxFor("GET", "/oauth/session-limit?login_session="+held, nil, "")
		f.svc.handleSessionLimit(c)
		if w.Code != 200 || !strings.Contains(w.Body.String(), a) || !strings.Contains(w.Body.String(), b) {
			t.Fatalf("the choices: %d %s", w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "code-1") {
			t.Error("the choices show the backup codes")
		}

		force := func(end, login string) map[string]interface{} {
			raw, _ := json.Marshal(map[string]string{"terminate_session_id": end, "login_session": login})
			c, w := ctxFor("POST", "/oauth/force-login", raw, "")
			f.svc.handleForceLogin(c)
			out := map[string]interface{}{}
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			return out
		}
		// Still over the limit after one: asked again.
		again := force(a, held)
		if again["concurrent_limit_reached"] != true || again["redirect_url"] != nil {
			t.Fatalf("over the limit still: %v", again)
		}
		if spent := force(b, held); spent["error"] != "login_session_expired" {
			t.Errorf("the held sign-in works twice: %v", spent)
		}
		next, _ := again["login_session"].(string)
		done := force(b, next)
		if done["redirect_url"] == nil || done["backup_codes"] == nil {
			t.Fatalf("the sign-in did not finish: %v", done)
		}
		var amr string
		if err := f.db.Pool.QueryRow(f.orgCtx, `SELECT COALESCE(auth_methods::text, '') FROM sessions
			WHERE user_id = $1 AND COALESCE(revoked, false) = false`, u).Scan(&amr); err != nil || !strings.Contains(amr, "mfa") {
			t.Errorf("the new session's methods: %q %v, want the second factor kept", amr, err)
		}
	})

	t.Run("a pending sign-in nobody finished has no choices", func(t *testing.T) {
		f.mini.Set("login_session:open", `{"client_id":"x"}`)
		c, w := ctxFor("GET", "/oauth/session-limit?login_session=open", nil, "")
		f.svc.handleSessionLimit(c)
		if w.Code != 400 {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	})
}

func TestALogoutIsNotDeliveredToThisHost(t *testing.T) {
	prev := relyingPartyGuard
	relyingPartyGuard = realRelyingPartyGuard
	t.Cleanup(func() { relyingPartyGuard = prev })
	reached := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer srv.Close()
	_, err := relyingPartyGuard().Client(backchannelLogoutTimeout).Get(srv.URL)
	if reached || err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("reached=%v err=%v", reached, err)
	}
}
