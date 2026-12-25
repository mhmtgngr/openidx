package identity

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/appaccess"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// identityPublic are the writes that take no token: there is no administrator to ask.
var identityPublic = map[string]bool{
	"POST /api/v1/identity/users/forgot-password":     true,
	"POST /api/v1/identity/users/reset-password":      true,
	"POST /api/v1/identity/verify-email":              true,
	"POST /api/v1/identity/invitations/:token/accept": true,
	"POST /api/v1/identity/invitations/:token/mfa":    true,
	"POST /api/v1/identity/federation/discover":       true,
	"POST /api/v1/identity/mfa/push/enroll/complete":  true,
}

// Every administrative write in this service's own route table needs a recent
// second factor where STEPUP_GATE enforces, and the self-service routes never
// ask: an administrator without a factor enrols one there. The walk reads the
// table, so a route added later is held to it.
func TestIdentityAdminWritesNeedAFreshSecondFactor(t *testing.T) {
	db, cleanup := setupMigratedDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)
	ctx := orgctx.WithBypassRLS(context.Background())
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	org := orgctx.Org{ID: middleware.DefaultOrgID, Slug: "default"}

	var admin string
	if err := db.Pool.QueryRow(ctx, `INSERT INTO users (org_id, username, email, enabled)
		VALUES ($1::uuid, $2::text, $2::text || '@example.test', true) RETURNING id::text`, org.ID, "stepup-"+suffix).Scan(&admin); err != nil {
		t.Fatalf("seed administrator: %v", err)
	}
	// A session whose second factor was verified this long ago; never, if negative.
	session := func(ago time.Duration) string {
		t.Helper()
		sid := uuid.NewString()
		var verified interface{}
		if ago >= 0 {
			verified = time.Now().Add(-ago)
		}
		if _, err := db.Pool.Exec(ctx, `INSERT INTO sessions (id, user_id, client_id, expires_at, org_id, mfa_verified_at)
			VALUES ($1::uuid, $2::uuid, 'admin-console', NOW() + interval '1 hour', $3::uuid, $4)`, sid, admin, org.ID, verified); err != nil {
			t.Fatalf("seed session: %v", err)
		}
		return sid
	}
	jwks := jwksServer(t)
	const issuer = "https://issuer.example.test"
	token := func(sub, sid string, roles []string) string {
		claims := jwt.MapClaims{"sub": sub, "org_id": org.ID, "roles": roles}
		if sid != "" {
			claims["sid"] = sid
		}
		return token(t, issuer, claims)
	}

	engine := func(gate string, at ...orgctx.Org) *gin.Engine {
		requestOrg := append(at, org)[0]
		cfg := &config.Config{OAuthIssuer: issuer, OAuthJWKSURL: jwks.URL, StepUpGate: gate, StepUpMaxAge: 15 * time.Minute}
		svc := NewService(db, &database.RedisClient{}, cfg, zap.NewNop())
		r := gin.New()
		// The handlers run against what a bare test process has. One that
		// panics was reached, which is all the walk below asks.
		r.Use(gin.CustomRecovery(func(c *gin.Context, _ any) { c.AbortWithStatus(http.StatusInternalServerError) }))
		r.Use(func(c *gin.Context) {
			c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), requestOrg))
			c.Next()
		})
		RegisterRoutes(r, svc)
		return r
	}
	send := func(r *gin.Engine, method, path, bearer, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+bearer)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	stopped := func(w *httptest.ResponseRecorder) bool {
		return w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), `"error":"step_up_required"`)
	}
	concrete := func(route string) string {
		parts := strings.Split(route, "/")
		for i, p := range parts {
			if strings.HasPrefix(p, ":") {
				parts[i] = "00000000-0000-0000-0000-0000000000aa"
			}
		}
		return strings.Join(parts, "/")
	}
	count := func(query string, args ...interface{}) int {
		t.Helper()
		var n int
		if err := db.Pool.QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}

	asAdmin := []string{"admin"}
	fresh := token(admin, session(time.Minute), asAdmin)
	stale := token(admin, session(time.Hour), asAdmin)
	never := token(admin, session(-1), asAdmin)
	noSession := token(admin, "", asAdmin)
	enforce := engine("enforce")

	gated := 0
	for _, ri := range enforce.Routes() {
		if !strings.HasPrefix(ri.Path, "/api/v1/identity/") {
			continue
		}
		key, path := ri.Method+" "+ri.Path, concrete(ri.Path)
		if ri.Method == http.MethodGet || isIdentitySelfService(ri.Path) || identityPublic[key] {
			if w := send(enforce, ri.Method, path, never, `{}`); stopped(w) {
				t.Errorf("%s asked for a second factor; it is not an administrative write", key)
			}
			continue
		}
		gated++
		for name, bearer := range map[string]string{"stale": stale, "never verified": never, "no session": noSession} {
			if w := send(enforce, ri.Method, path, bearer, `{}`); !stopped(w) {
				t.Errorf("%s with a second factor that is %s: %d %.120s, want 403 step_up_required", key, name, w.Code, w.Body)
			}
		}
		if w := send(enforce, ri.Method, path, fresh, `{}`); stopped(w) {
			t.Errorf("%s was refused with a fresh second factor", key)
		}
	}
	if gated < 30 {
		t.Fatalf("only %d administrative writes were found; the walk is not reading the route table", gated)
	}

	// One of them, by what it leaves behind.
	name := "stepup-made-" + suffix
	body := `{"userName":"` + name + `","username":"` + name + `","enabled":true,"email":"` + name + `@example.test",` +
		`"emails":[{"value":"` + name + `@example.test","primary":true}],"name":{"givenName":"A","familyName":"B"}}`
	made := func() int { return count(`SELECT COUNT(*) FROM users WHERE username = $1`, name) }
	events := func(eventType string) int {
		return count(`SELECT COUNT(*) FROM unified_audit_events
			WHERE source = 'identity' AND event_type = $1 AND user_id = $2 AND org_id = $3::uuid`, eventType, admin, org.ID)
	}
	if n := events(appaccess.EventTypeStepUpRequired); n < gated {
		t.Errorf("%d refusals recorded for %d refused routes", n, gated)
	}
	if w := send(enforce, http.MethodPost, "/api/v1/identity/users", stale, body); !stopped(w) || made() != 0 {
		t.Fatalf("stale: %d, %d made; want a refusal and none", w.Code, made())
	}
	if w := send(enforce, http.MethodPost, "/api/v1/identity/users", fresh, body); w.Code != http.StatusCreated || made() != 1 {
		t.Fatalf("fresh: %d %s, %d made; want 201 and one", w.Code, w.Body, made())
	}
	name += "-observed"
	body = strings.ReplaceAll(body, "stepup-made-"+suffix, name)
	before := events(appaccess.EventTypeStepUpWouldRequire)
	if w := send(engine("observe"), http.MethodPost, "/api/v1/identity/users", stale, body); w.Code != http.StatusCreated || made() != 1 {
		t.Fatalf("observe: %d %s, %d made; want 201 and one", w.Code, w.Body, made())
	}
	if n := events(appaccess.EventTypeStepUpWouldRequire); n != before+1 {
		t.Errorf("observe recorded %d decisions, want 1", n-before)
	}
	// A platform administrator at work in another organization: their session is
	// in their own, and its second factor is as fresh or stale there.
	var other orgctx.Org
	other.Slug = "stepup-other-" + suffix
	if err := db.Pool.QueryRow(ctx, `INSERT INTO organizations (name, slug) VALUES ($1, $1) RETURNING id::text`, other.Slug).Scan(&other.ID); err != nil {
		t.Fatalf("seed organization: %v", err)
	}
	platform := []string{"admin", "super_admin"}
	name += "-elsewhere"
	body = strings.ReplaceAll(body, strings.TrimSuffix(name, "-elsewhere"), name)
	elsewhere := engine("enforce", other)
	if w := send(elsewhere, http.MethodPost, "/api/v1/identity/users", token(admin, session(time.Hour), platform), body); !stopped(w) || made() != 0 {
		t.Errorf("another organization, stale: %d %s, %d made; want a refusal", w.Code, w.Body, made())
	}
	if w := send(elsewhere, http.MethodPost, "/api/v1/identity/users", token(admin, session(time.Minute), platform), body); w.Code != http.StatusCreated || made() != 1 {
		t.Errorf("another organization, fresh: %d %s, %d made; want 201 and one", w.Code, w.Body, made())
	}
	if w := send(engine("off"), http.MethodPost, "/api/v1/identity/users", stale, body); stopped(w) {
		t.Error("the gate asked while it is off")
	}
}
