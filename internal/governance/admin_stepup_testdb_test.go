package governance

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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
	"github.com/openidx/openidx/internal/migrations"
)

// Every governance write an administrator makes as one needs a recent second
// factor where STEPUP_GATE enforces; their own access requests and the evaluate
// routes (noStepUp) do not, and an ordinary approver is never asked. The walk
// reads the service's route table, so a route added later is held to it.
func TestGovernanceAdminWritesNeedAFreshSecondFactor(t *testing.T) {
	db, cleanup := setupTestDB(t)
	if db == nil {
		return
	}
	defer cleanup()
	gin.SetMode(gin.TestMode)
	ctx := orgctx.WithBypassRLS(context.Background())
	if err := migrations.NewMigrator(db.Pool.Raw(), zap.NewNop()).MigrateTo(ctx, -1); err != nil {
		t.Fatalf("migrate: %v", err)
	}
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
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://issuer.example.test"
	token := func(sub, sid string, roles []string) string {
		t.Helper()
		claims := jwt.MapClaims{"sub": sub, "iss": issuer, "exp": time.Now().Add(time.Hour).Unix(),
			middleware.OrgIDClaim: org.ID, middleware.APIAccessClaim: true, "roles": roles}
		if sid != "" {
			claims["sid"] = sid
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["typ"] = middleware.AccessTokenType
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}

	engine := func(gate string, at ...orgctx.Org) *gin.Engine {
		requestOrg := append(at, org)[0]
		cfg := &config.Config{OAuthIssuer: issuer, StepUpGate: gate, StepUpMaxAge: 15 * time.Minute}
		svc := NewService(db, &database.RedisClient{}, cfg, zap.NewNop())
		svc.jwksCachedKey, svc.jwksCacheExpiry = &key.PublicKey, time.Now().Add(time.Hour)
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
		if !strings.HasPrefix(ri.Path, "/api/v1/governance/") {
			continue
		}
		key, path := ri.Method+" "+ri.Path, concrete(ri.Path)
		if ri.Method == http.MethodGet || noStepUp[key] {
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
	if gated < 20 {
		t.Fatalf("only %d administrative writes were found; the walk is not reading the route table", gated)
	}

	// One of them, by what it leaves behind.
	name := "stepup-made-" + suffix
	body := `{"name":"` + name + `","type":"separation_of_duty","enabled":true,"rules":[]}`
	made := func() int { return count(`SELECT COUNT(*) FROM policies WHERE name = $1`, name) }
	events := func(eventType string) int {
		return count(`SELECT COUNT(*) FROM unified_audit_events
			WHERE source = 'governance' AND event_type = $1 AND user_id = $2 AND org_id = $3::uuid`, eventType, admin, org.ID)
	}
	if n := events(appaccess.EventTypeStepUpRequired); n < gated {
		t.Errorf("%d refusals recorded for %d refused routes", n, gated)
	}
	if w := send(enforce, http.MethodPost, "/api/v1/governance/policies", stale, body); !stopped(w) || made() != 0 {
		t.Fatalf("stale: %d, %d made; want a refusal and none", w.Code, made())
	}
	if w := send(enforce, http.MethodPost, "/api/v1/governance/policies", fresh, body); w.Code != http.StatusCreated || made() != 1 {
		t.Fatalf("fresh: %d %s, %d made; want 201 and one", w.Code, w.Body, made())
	}
	name += "-observed"
	body = strings.ReplaceAll(body, "stepup-made-"+suffix, name)
	before := events(appaccess.EventTypeStepUpWouldRequire)
	if w := send(engine("observe"), http.MethodPost, "/api/v1/governance/policies", stale, body); w.Code != http.StatusCreated || made() != 1 {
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
	if w := send(elsewhere, http.MethodPost, "/api/v1/governance/policies", token(admin, session(time.Hour), platform), body); !stopped(w) || made() != 0 {
		t.Errorf("another organization, stale: %d %s, %d made; want a refusal", w.Code, w.Body, made())
	}
	if w := send(elsewhere, http.MethodPost, "/api/v1/governance/policies", token(admin, session(time.Minute), platform), body); w.Code != http.StatusCreated || made() != 1 {
		t.Errorf("another organization, fresh: %d %s, %d made; want 201 and one", w.Code, w.Body, made())
	}
	if w := send(engine("off"), http.MethodPost, "/api/v1/governance/policies", stale, body); stopped(w) {
		t.Error("the gate asked while it is off")
	}
	// An approver without an admin role answers to their handler, not the gate.
	if w := send(enforce, http.MethodPost, "/api/v1/governance/requests/00000000-0000-0000-0000-0000000000aa/approve",
		token(admin, session(-1), []string{"user"}), `{}`); stopped(w) {
		t.Error("an approver without an admin role was asked for a second factor")
	}
	for key := range noStepUp {
		found := false
		for _, ri := range enforce.Routes() {
			found = found || ri.Method+" "+ri.Path == key
		}
		if !found {
			t.Errorf("noStepUp names %s, which is not a route", key)
		}
	}
}
