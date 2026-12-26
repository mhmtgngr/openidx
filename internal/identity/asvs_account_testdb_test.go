package identity

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
