package middleware_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/admin"
	adminhandlers "github.com/openidx/openidx/internal/admin/handlers"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/opa"
	"github.com/openidx/openidx/internal/common/orgctx"
)

var (
	delegatedTable = regexp.MustCompile(`(?s)delegated_routes := \{\n(.*?)\n\}`)
	delegatedRow   = regexp.MustCompile(`"([^"]+)": "([^"]+)"`)
	askedInSource  = regexp.MustCompile(`RequirePermission\("([^"]+)", "([^"]+)"\)`)
)

// selfHealRoutes registers the routes as cmd/admin-api does, for a caller with
// the given roles and permissions, and returns the engine.
func selfHealRoutes(roles []string, perms []middleware.PermissionEntry, install gin.HandlerFunc) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(gin.CustomRecoveryWithWriter(nil, func(c *gin.Context, _ any) { c.AbortWithStatus(599) }))
	v1 := r.Group("/api/v1", func(c *gin.Context) {
		c.Set("user_id", "u-1")
		c.Set("roles", roles)
		c.Set("permissions", perms)
	})
	adminhandlers.SelfHealRoutes(v1, adminhandlers.NewSelfHealHandler(zap.NewNop(), "", "", nil),
		admin.RequireAdmin(), middleware.RequirePermission("selfheal", "manage"), install)
	return r
}

func answers(r *gin.Engine, ri gin.RouteInfo) int {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(ri.Method, ri.Path, strings.NewReader("{}")))
	return w.Code
}

// The policy's delegated_routes table is the routes a service guards with
// RequirePermission, each with that permission, and nothing else. A route
// missing from it refuses a delegation the service honours; one too many, or
// one of governance's, whose own checks step aside for the policy, grants what
// the service keeps for administrators.
func TestThePolicyDelegatesOnlyWhatTheServicesDo(t *testing.T) {
	// What the three guarded services ask for, from their source.
	asked := map[string]bool{}
	for _, dir := range []string{"cmd/admin-api", "cmd/governance-service", "cmd/provisioning-service",
		"internal/admin", "internal/governance", "internal/provisioning", "internal/organization", "internal/notifications"} {
		require.NoError(t, filepath.WalkDir(filepath.Join("../../..", dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			raw, err := os.ReadFile(path)
			for _, m := range askedInSource.FindAllStringSubmatch(string(raw), -1) {
				asked[m[1]+":"+m[2]] = true
			}
			return err
		}))
	}
	require.Equal(t, map[string]bool{"selfheal:manage": true}, asked,
		"a service asks for another permission: give its routes a row in delegated_routes and a case here")

	// Which routes ask for it: an administrator without the permission is
	// refused there and nowhere else.
	want := map[string]string{}
	stop := func(c *gin.Context) { c.AbortWithStatus(http.StatusOK) }
	r := selfHealRoutes([]string{"admin"}, nil, stop)
	for _, ri := range r.Routes() {
		if answers(r, ri) == http.StatusForbidden {
			want[ri.Method+" "+ri.Path] = "selfheal:manage"
		}
	}
	require.NotEmpty(t, want)

	raw, err := os.ReadFile(policyFile)
	require.NoError(t, err)
	block := delegatedTable.FindStringSubmatch(string(raw))
	require.NotNil(t, block, "no delegated_routes table in %s", policyFile)
	got := map[string]string{}
	for _, row := range methodRow.FindAllStringSubmatch(block[1]+"\n", -1) {
		for _, route := range delegatedRow.FindAllStringSubmatch(row[2], -1) {
			got[row[1]+" "+route[1]] = route[2]
		}
	}
	assert.Equal(t, want, got)
}

// A delegate OPA lets through still meets the service: these routes need an
// administrator of the installation besides the permission, and so refuse a
// delegate who is not one.
func TestADelegateOPALetsThroughStillMeetsTheServicesChecks(t *testing.T) {
	delegated := []middleware.PermissionEntry{{Resource: "selfheal", Action: "manage"}}
	stop := func(c *gin.Context) { c.AbortWithStatus(http.StatusOK) }
	user, administrator := selfHealRoutes([]string{"user"}, delegated, stop), selfHealRoutes([]string{"admin"}, delegated, stop)
	for _, ri := range user.Routes() {
		assert.Equal(t, http.StatusForbidden, answers(user, ri), "%s %s for a delegate who is no administrator", ri.Method, ri.Path)
		if ri.Method != http.MethodGet {
			assert.Equal(t, http.StatusOK, answers(administrator, ri), "%s %s for an administrator with the permission", ri.Method, ri.Path)
		}
	}
}

// Each service that asks OPA tells it the caller's delegations, resolved first.
func TestEveryOPAGateIsToldTheDelegations(t *testing.T) {
	for _, service := range []string{"admin-api", "governance-service", "provisioning-service"} {
		raw, err := os.ReadFile("../../../cmd/" + service + "/main.go")
		require.NoError(t, err)
		assert.Contains(t, string(raw), "middleware.DelegatedPermissions(db.Pool), opaGate)", service)
	}
}

// brokenDB refuses every query and keeps the arguments it was given.
type brokenDB struct{ asked [][]any }

func (b *brokenDB) Query(_ context.Context, _ string, args ...any) (pgx.Rows, error) {
	b.asked = append(b.asked, args)
	return nil, errors.New("the database is away")
}

// A delegation that cannot be read counts as none, and without an organization
// none is looked for.
func TestADelegationThatCannotBeReadCountsAsNone(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input opa.Input `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(map[string]any{"result": opa.Decision{Allow: len(body.Input.User.DelegatedPermissions) > 0}})
	}))
	defer srv.Close()
	db := &brokenDB{}
	for _, orgID := range []string{"", "org-1"} {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			if orgID != "" {
				c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: orgID}))
			}
			c.Set("user_id", "u-1")
			c.Set("roles", []string{"user"})
		}, middleware.DelegatedPermissions(db), middleware.OPAAuthz(opa.NewClient(srv.URL, zap.NewNop()), zap.NewNop(), false))
		r.GET("/x", func(c *gin.Context) { c.Status(http.StatusOK) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/x", nil))
		assert.Equal(t, http.StatusForbidden, w.Code, "organization %q", orgID)
	}
	assert.Equal(t, [][]any{{"u-1", "org-1"}}, db.asked)
}
