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
	"github.com/openidx/openidx/internal/common/pwhash"
)

type changeDirectory struct{ DirectoryAuthenticator }

func (changeDirectory) AuthenticateUser(_ context.Context, _, _, password string) error {
	if password != "right" {
		return errors.New("the directory refused")
	}
	return nil
}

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

// The organization's own name is a word an attacker tries, and a password kept
// in a directory is held to the same lists.
func TestPasswordsMayNotRestOnTheOrganizationsName(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(t.Context(), orgctx.Org{ID: org})
	svc := NewService(db, nil, &config.Config{}, zap.NewNop())
	svc.SetDirectoryService(changeDirectory{})
	if err := svc.CheckNewPassword(ctx, "Contoso-2027!"); err != nil {
		t.Fatalf("before the organization has the name: %v", err)
	}
	if _, err := db.Pool.Exec(orgctx.WithBypassRLS(ctx), `UPDATE organizations SET name = 'Contoso' WHERE id = $1`, org); err != nil {
		t.Fatal(err)
	}
	var refused *PasswordPolicyError
	if err := svc.CheckNewPassword(ctx, "Contoso-2027!"); !errors.As(err, &refused) {
		t.Errorf("a password made of the organization's name: %v", err)
	}
	var id string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, source, directory_id)
		VALUES ($1, 'dir-' || gen_random_uuid(), gen_random_uuid() || '@example.test', 'ldap', gen_random_uuid()) RETURNING id::text`, org).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var change *PasswordChangeError
	if _, err := svc.ChangeOwnPassword(ctx, id, "right", "administrator", ""); !errors.As(err, &change) || !strings.Contains(err.Error(), "most common") {
		t.Errorf("a common password for a directory account: %v", err)
	}
	if _, err := svc.ChangeOwnPassword(ctx, id, "right", "x9!kQ2#v", ""); err != nil {
		t.Errorf("the length is the directory's to rule: %v", err)
	}
}

// An application stays on the list after its last token has expired: the
// recorded consent still lets it in without asking.
func TestARecordedConsentIsListedWithoutAToken(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(t.Context(), orgctx.Org{ID: org})
	svc := NewService(db, nil, &config.Config{}, zap.NewNop())
	var id string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email)
		VALUES ($1, 'c-' || gen_random_uuid(), gen_random_uuid() || '@example.test') RETURNING id::text`, org).Scan(&id); err != nil {
		t.Fatal(err)
	}
	list := func() string {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
		c.Set("user_id", id)
		if svc.handleListUserConsents(c); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return w.Body.String()
	}
	if got := list(); strings.Contains(got, "some-app") {
		t.Fatalf("listed before consent: %s", got)
	}
	if _, err := db.Pool.Exec(ctx, `INSERT INTO oauth_user_consents (org_id, user_id, client_id, scopes) VALUES ($1, $2, 'some-app', 'openid email')`, org, id); err != nil {
		t.Fatal(err)
	}
	if got := list(); !strings.Contains(got, "some-app") || !strings.Contains(got, "email") {
		t.Errorf("a recorded consent is not listed: %s", got)
	}
}

// The current password is a place to guess it, so it is held to the sign-in
// lockout, for a local account and a directory one.
func TestAPasswordChangeCountsWrongPasswordsAndRefusesALockedAccount(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(t.Context(), orgctx.Org{ID: org})
	svc := NewService(db, nil, &config.Config{}, zap.NewNop())
	svc.SetDirectoryService(changeDirectory{})

	hash, err := pwhash.Hash("right")
	if err != nil {
		t.Fatal(err)
	}
	var dir string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO directory_integrations (id, name, type, config, org_id)
		VALUES (gen_random_uuid(), 'lockout', 'ldap', '{}', $1) RETURNING id::text`, org).Scan(&dir); err != nil {
		t.Fatal(err)
	}
	user := func(source string, directoryID *string) string {
		var id string
		if err := db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, source, directory_id, password_hash)
			VALUES ($1, 'lk-' || gen_random_uuid(), gen_random_uuid() || '@example.test', $2, $3, $4) RETURNING id::text`,
			org, source, directoryID, hash).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	failures := func(id string) (n int, locked bool) {
		if err := db.Pool.QueryRow(ctx, `SELECT failed_login_count, COALESCE(locked_until > NOW(), false)
			FROM users WHERE id = $1 AND org_id = $2`, id, org).Scan(&n, &locked); err != nil {
			t.Fatal(err)
		}
		return n, locked
	}
	change := func(id, current string) string {
		_, err := svc.ChangeOwnPassword(ctx, id, current, "Mine0nly-Pass!", "")
		var refused *PasswordChangeError
		if err != nil && !errors.As(err, &refused) {
			t.Fatalf("change: %v", err)
		}
		if err != nil {
			return refused.Message
		}
		return ""
	}

	for name, id := range map[string]string{"local": user("local", nil), "directory": user("ldap", &dir)} {
		t.Run(name, func(t *testing.T) {
			change(id, "wrong")
			if n, _ := failures(id); n != 1 {
				t.Fatalf("a wrong password counted %d, want 1", n)
			}
			if msg := change(id, "right"); msg != "" {
				t.Fatalf("the right password was refused: %s", msg)
			}
			if n, _ := failures(id); n != 0 {
				t.Errorf("the right password left the count at %d", n)
			}
			for range 5 {
				change(id, "wrong")
			}
			if _, locked := failures(id); !locked {
				t.Fatal("five wrong passwords did not lock the account")
			}
			if msg := change(id, "right"); !strings.Contains(msg, "Too many attempts") {
				t.Errorf("a locked account answered %q", msg)
			}
		})
	}
}
