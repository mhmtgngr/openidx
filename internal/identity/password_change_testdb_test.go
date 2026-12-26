package identity

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
)

type changeDirectory struct{ DirectoryAuthenticator }

func (changeDirectory) ChangePassword(_ context.Context, _, _, current, _ string) error {
	if current != "right" {
		return errors.New("the directory refused")
	}
	return nil
}

func TestWhoMustChangeTheirPassword(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(t.Context(), orgctx.Org{ID: org})
	svc := NewService(db, nil, &config.Config{}, zap.NewNop())
	svc.SetDirectoryService(changeDirectory{})
	one := func(q string, args ...any) (v string) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	user := func(source string, must bool) string {
		return one(`INSERT INTO users (org_id, username, email, source, password_must_change)
			VALUES ($1, 'pw-' || gen_random_uuid(), gen_random_uuid() || '@example.test', $2, $3) RETURNING id::text`, org, source, must)
	}
	must := func(id string) bool {
		t.Helper()
		m, err := svc.MustChangePassword(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	if must(user("local", false)) || !must(user("local", true)) || !must(user("ldap", true)) {
		t.Error("the flag is not what is reported")
	}
	if must(user("azure_ad", true)) {
		t.Error("a person whose password is held by Entra ID could never comply")
	}

	set := func(id, caller, body string) {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)).WithContext(ctx)
		c.Request.Header.Set("Content-Type", "application/json")
		c.Params = gin.Params{{Key: "id", Value: id}}
		c.Set("user_id", caller)
		if svc.handleAdminSetPassword(c); w.Code != http.StatusOK {
			t.Fatalf("set password: %d %s", w.Code, w.Body)
		}
	}
	u := user("local", false)
	if set(u, "someone-else", `{"password":"Temp0rary-Pass!"}`); !must(u) {
		t.Error("a password set by an administrator is not temporary")
	}
	if set(u, "someone-else", `{"password":"Temp0rary-Pass!","temporary":false}`); must(u) {
		t.Error("temporary: false was not taken")
	}
	if set(u, u, `{"password":"Temp0rary-Pass!"}`); must(u) {
		t.Error("an administrator's own password is temporary")
	}

	dir := one(`SELECT gen_random_uuid()::text`)
	if _, err := db.Pool.Exec(ctx, `INSERT INTO directory_integrations (id, name, type, config, org_id) VALUES ($1, 'd', 'ldap', '{}', $2)`, dir, org); err != nil {
		t.Fatal(err)
	}
	d := user("ldap", true)
	if _, err := db.Pool.Exec(ctx, `UPDATE users SET directory_id = $2 WHERE id = $1`, d, dir); err != nil {
		t.Fatal(err)
	}
	var refused *PasswordChangeError
	if _, err := svc.ChangeOwnPassword(ctx, d, "wrong", "Mine0nly-Pass!", ""); !errors.As(err, &refused) || !must(d) {
		t.Errorf("a refusal of the directory: %v", err)
	}
	if w, err := svc.ChangeOwnPassword(ctx, d, "right", "Mine0nly-Pass!", ""); err != nil || len(w) > 0 || must(d) {
		t.Errorf("a change the directory took: %v %v", w, err)
	}
}
