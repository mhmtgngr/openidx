package identity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
)

func TestAPushApprovalIsSpentOnce(t *testing.T) {
	f := newPushGateFixture(t)
	const id = "33333333-0000-0000-0000-0000000000a1"
	f.challenge(t, id, pushOwner, pushDevSelf, "42")
	spend := func(user string) bool {
		ok, err := f.svc.SpendPushMFAChallenge(f.ctx, id, user)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if spend(pushOwner) {
		t.Error("a pending challenge was spent")
	}
	if _, err := f.db.Pool.Exec(f.ctx, `UPDATE mfa_push_challenges SET status = 'approved' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if spend(pushOther) {
		t.Error("another user spent the approval")
	}
	if !spend(pushOwner) {
		t.Error("the user's own approval was refused")
	}
	if spend(pushOwner) {
		t.Error("one approval was spent twice")
	}
}

// Eight characters, not eight bytes.
func TestThePasswordMinimumCountsCharacters(t *testing.T) {
	s := &Service{logger: zap.NewNop()}
	for password, short := range map[string]bool{"Şğüö1!": true, "Şğüöçı1!": false} {
		if got := s.ValidatePasswordPolicy(password) != nil; got != short {
			t.Errorf("%q refused = %v, want %v", password, got, short)
		}
	}
}

// The policy answers before the invitation is claimed, so nothing is spent; the
// service here has no database to claim it in.
func TestAnInvitationIsHeldToThePasswordPolicy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Service{logger: zap.NewNop(), cfg: &config.Config{}}
	r := gin.New()
	r.POST("/invitations/:token/accept", s.handleAcceptInvitation)
	req := httptest.NewRequest(http.MethodPost, "/invitations/t/accept", strings.NewReader(`{"username":"u","password":"short"}`))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: pushOrg}))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "at least 8 characters") {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}

// A person may close their own account; a token still held does not reopen it.
func TestAPersonCannotReopenTheirClosedAccount(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)
	const org = "00000000-0000-0000-0000-000000000010"
	ctx := orgctx.With(t.Context(), orgctx.Org{ID: org})
	var user string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1, 'closed-' || gen_random_uuid(), gen_random_uuid() || '@example.test', false) RETURNING id::text`, org).Scan(&user); err != nil {
		t.Fatal(err)
	}
	svc := NewService(db, nil, &config.Config{}, zap.NewNop())
	r := gin.New()
	r.PUT("/users/me", func(c *gin.Context) { c.Set("user_id", user) }, svc.handleUpdateCurrentUser)
	req := httptest.NewRequest(http.MethodPut, "/users/me", strings.NewReader(`{"enabled":true}`)).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	var enabled bool
	if err := db.Pool.QueryRow(ctx, `SELECT enabled FROM users WHERE id = $1`, user).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusForbidden || enabled {
		t.Errorf("status %d, enabled %v", w.Code, enabled)
	}
}

// A push challenge belongs to the organization it was asked in, on the real
// schema, and is approved and spent there only.
func TestAPushChallengeBelongsToItsOrganization(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	base := orgctx.With(t.Context(), orgctx.Org{ID: "00000000-0000-0000-0000-000000000010"})
	one := func(ctx context.Context, q string, args ...any) (v string) {
		t.Helper()
		if err := db.Pool.QueryRow(ctx, q, args...).Scan(&v); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return v
	}
	org := one(base, `INSERT INTO organizations (name, slug) VALUES ('Push', 'push-' || gen_random_uuid()) RETURNING id::text`)
	ctx := orgctx.With(t.Context(), orgctx.Org{ID: org})
	user := one(ctx, `INSERT INTO users (org_id, username, email) VALUES ($1, 'push-' || gen_random_uuid(), gen_random_uuid() || '@example.test') RETURNING id::text`, org)
	device := one(ctx, `INSERT INTO mfa_push_devices (user_id, device_token, platform, enabled, org_id) VALUES ($1, gen_random_uuid()::text, 'android', true, $2) RETURNING id::text`, user, org)
	id := one(ctx, `SELECT gen_random_uuid()::text`)
	svc := NewService(db, nil, &config.Config{}, zap.NewNop())
	if err := svc.storePushChallenge(ctx, &PushMFAChallenge{ID: id, UserID: user, DeviceID: device, ChallengeCode: "42",
		Status: "approved", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if got := one(ctx, `SELECT org_id::text FROM mfa_push_challenges WHERE id = $1`, id); got != org {
		t.Errorf("challenge stored in organization %s, want %s", got, org)
	}
	for _, step := range []struct {
		ctx  context.Context
		want bool
	}{{base, false}, {ctx, true}} {
		if ok, err := svc.SpendPushMFAChallenge(step.ctx, id, user); err != nil || ok != step.want {
			t.Errorf("spent = %v, %v; want %v", ok, err, step.want)
		}
	}
}
