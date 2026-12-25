package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// A sign-in, successful or not, is recorded in the person's organization and
// counted for the alert on failed sign-ins.
func TestSignInsAreRecordedInTheirOrganizationAndCounted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newMFAGraceFixture(t)
	const defaultOrg = "00000000-0000-0000-0000-000000000010"
	f.org = "00000000-0000-0000-0000-0000000000e1"
	f.orgCtx = orgctx.With(context.Background(), orgctx.Org{ID: f.org})
	f.exec(`INSERT INTO organizations (id, name, slug) VALUES ($1::uuid, 'Records', 'records')`, f.org)
	u := f.user("recorded")

	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.org}))
		c.Next()
	})
	router.POST("/oauth/login", f.s.handleLogin)
	login := func(password string) int {
		ls := GenerateRandomToken(16)
		if err := f.s.redis.Client.Set(context.Background(), "login_session:"+ls,
			`{"client_id":"grace-client","redirect_uri":"https://app.example.test/callback","scope":"openid","state":"s"}`, time.Minute).Err(); err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(map[string]string{"username": u.UserName, "password": password, "login_session": ls})
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/oauth/login", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		router.ServeHTTP(w, req)
		return w.Code
	}
	count := func(outcome string) float64 {
		return counted(t, "openidx_auth_attempts_total", map[string]string{"method": "password", "outcome": outcome})
	}
	failures, successes := count("failure"), count("success")

	if code := login("not-the-password"); code != http.StatusUnauthorized {
		t.Fatalf("a wrong password answered %d", code)
	}
	if code := login(mfaGracePassword); code != http.StatusOK {
		t.Fatalf("the right password answered %d", code)
	}

	if got := count("failure") - failures; got != 1 {
		t.Errorf("failed sign-ins counted: %v, want 1", got)
	}
	if got := count("success") - successes; got != 1 {
		t.Errorf("successful sign-ins counted: %v, want 1", got)
	}
	for action, actor := range map[string]string{"login_failed": u.UserName, "login": u.ID} {
		var org string
		for deadline := time.Now().Add(5 * time.Second); org == "" && time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			for _, candidate := range []string{f.org, defaultOrg} {
				ctx := orgctx.With(context.Background(), orgctx.Org{ID: candidate})
				_ = f.db.Pool.QueryRow(ctx, `SELECT org_id::text FROM audit_events WHERE action = $1 AND actor_id = $2`, action, actor).Scan(&org)
				if org != "" {
					break
				}
			}
		}
		if org != f.org {
			t.Errorf("%s was recorded in organization %q, want the person's, %q", action, org, f.org)
		}
	}
}
