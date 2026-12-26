package oauth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/identity"
)

// A password an administrator set opens one sign-in, and that one ends in a
// password of the person's own.
func TestATemporaryPasswordIsChangedAtSignIn(t *testing.T) {
	f := newSessionEndFixture(t)
	const temporary, own = "Temp0rary-Pass!", "Mine0nly-Pass!"
	r := gin.New()
	r.POST("/oauth/login", f.svc.handleLogin)
	r.POST("/oauth/login/change-password", f.svc.handleLoginChangePassword)
	r.POST("/oauth/force-login", f.svc.handleForceLogin)
	post := func(path string, body map[string]string) (int, map[string]interface{}) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw)).WithContext(f.orgCtx)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		out := map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	name := func(id string) (n string) {
		if err := f.db.Pool.QueryRow(f.orgCtx, `SELECT username FROM users WHERE id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	login := func(user, password string) (int, map[string]interface{}) {
		raw, _ := json.Marshal(map[string]string{"client_id": f.clientID, "redirect_uri": "https://app.example.test/callback",
			"scope": "openid", "state": "s", "response_type": "code"})
		id := GenerateRandomToken(16)
		f.mini.Set("login_session:"+id, string(raw))
		return post("/oauth/login", map[string]string{"username": user, "password": password, "login_session": id})
	}
	sessions := func(user string) (n int) {
		if err := f.db.Pool.QueryRow(f.orgCtx, `SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND NOT COALESCE(revoked, false)`, user).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	set := func(user, password string, temporary bool) {
		t.Helper()
		if err := f.svc.identityService.SetPassword(identity.ContextWithActorID(f.orgCtx, "admin"), user, password, temporary); err != nil {
			t.Fatal(err)
		}
	}

	user := f.seedUser(t, "temporary")
	set(user, temporary, true)
	code, body := login(name(user), temporary)
	held, _ := body["password_change_session"].(string)
	if code != 200 || body["password_change_required"] != true || held == "" || body["redirect_url"] != nil || body["code"] != nil || sessions(user) != 0 {
		t.Fatalf("sign-in with a temporary password: %d %v, %d sessions", code, body, sessions(user))
	}
	change := func(session, current, next string) (int, map[string]interface{}) {
		return post("/oauth/login/change-password", map[string]string{"password_change_session": session, "current_password": current, "new_password": next})
	}

	// The held sign-in is good for nothing else.
	if _, b := post("/oauth/force-login", map[string]string{"login_session": held, "terminate_session_id": "x"}); b["error"] != "login_session_expired" {
		t.Errorf("force-login took it: %v", b)
	}
	for why, try := range map[string][2]string{
		"the same password": {temporary, temporary},
		"a wrong current":   {"Wr0ng-Pass!!", own},
		"a weak password":   {temporary, "short"},
	} {
		if code, b := change(held, try[0], try[1]); code != 400 || b["error"] != "password_change_refused" || b["error_description"] == "" {
			t.Errorf("%s: %d %v", why, code, b)
		}
	}
	if code, b := change("nobody", temporary, own); code != 400 || b["error"] != "login_session_expired" {
		t.Errorf("unknown session: %d %v", code, b)
	}
	if code, b := change(held, temporary, own); code != 200 || b["redirect_url"] == nil {
		t.Fatalf("the change did not finish the sign-in: %d %v", code, b)
	}
	if n := sessions(user); n != 1 {
		t.Errorf("%d sessions after the change, want 1", n)
	}
	if code, b := change(held, own, temporary); code != 400 || b["error"] != "login_session_expired" {
		t.Errorf("the held sign-in works twice: %d %v", code, b)
	}
	if code, b := login(name(user), temporary); code == 200 {
		t.Errorf("the temporary password still signs in: %v", b)
	}
	if code, b := login(name(user), own); code != 200 || b["redirect_url"] == nil {
		t.Errorf("sign-in with the new password: %d %v", code, b)
	}

	lasting := f.seedUser(t, "lasting")
	set(lasting, temporary, false)
	if code, b := login(name(lasting), temporary); code != 200 || b["redirect_url"] == nil {
		t.Errorf("a password set to last: %d %v", code, b)
	}

	// Only a sign-in that used the password is asked.
	set(lasting, temporary, true)
	for methods, want := range map[string]bool{"pwd mfa": true, "hwk mfa": false, "fed mfa": false, "": false} {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodPost, "/", nil).WithContext(f.orgCtx)
		if got := f.svc.passwordChangeStops(c, lasting, map[string]string{"client_id": f.clientID}, finishedSignIn{methods: strings.Fields(methods)}); got != want {
			t.Errorf("signed in with %q: stopped = %v", methods, got)
		}
	}
}
