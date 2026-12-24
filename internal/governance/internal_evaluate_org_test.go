package governance

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

type orgsByID map[string]orgctx.Org

func (o orgsByID) BySlug(context.Context, string) (orgctx.Org, error) {
	return orgctx.Org{}, middleware.ErrOrgNotFound
}

func (o orgsByID) ByID(_ context.Context, id string) (orgctx.Org, error) {
	if org, ok := o[id]; ok {
		return org, nil
	}
	return orgctx.Org{}, middleware.ErrOrgNotFound
}

// access-service's policy check runs in the organization it names, with the
// default-organization fallback on or off. Nobody else's X-Org-ID counts, and
// the token names an organization on the evaluate endpoints alone.
func TestAnInternalEvaluateRunsInTheOrganizationItNames(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const token, evaluate, list = "internal-secret", "/policies/p1/evaluate", "/policies"
	orgs := orgsByID{"default": {ID: "default"}, "other": {ID: "other"}}

	for _, tc := range []struct {
		name               string
		fallback           bool
		path, token, orgID string
		code               int
		org                string
	}{
		{"named, no fallback", false, evaluate, token, "other", 200, "other"},
		{"named, fallback on", true, evaluate, token, "other", 200, "other"},
		{"unnamed, fallback on", true, evaluate, token, "", 200, "default"},
		{"unnamed, no fallback", false, evaluate, token, "", 400, ""},
		{"an unknown organization is not the default one", true, evaluate, token, "gone", 400, ""},
		{"without the token", true, evaluate, "", "other", 200, "default"},
		{"with a wrong token", true, evaluate, "guess", "other", 200, "default"},
		{"on another endpoint", true, list, token, "other", 200, "default"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			r := gin.New()
			r.Use(middleware.TenantResolver(orgs, middleware.TenantResolverConfig{
				DefaultOrgFallback: tc.fallback,
				DefaultOrgID:       "default",
				InternalCall:       func(c *gin.Context) bool { return IsInternalEvaluate(c, token) },
			}))
			h := func(c *gin.Context) {
				org, _ := orgctx.From(c.Request.Context())
				got = org.ID
			}
			r.POST("/policies/:id/evaluate", h)
			r.POST("/policies", h)

			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			req.Header.Set(middleware.InternalTokenHeader, tc.token)
			req.Header.Set("X-Org-ID", tc.orgID)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.code || got != tc.org {
				t.Errorf("%d in %q, want %d in %q", w.Code, got, tc.code, tc.org)
			}
		})
	}
}
