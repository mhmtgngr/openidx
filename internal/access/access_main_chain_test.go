package access

import (
	"context"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// accessMainChain mounts svc behind the middleware cmd/access-service puts in
// front of RegisterRoutes, in main.go's order, keeping every one that shapes a
// response the proxy's tests read: the security headers (the service-wide
// Content-Security-Policy), CSRF protection, the service's CORS handler and
// the tenant resolver. Admission control, tracing, the access log, rate
// limiting, metrics and the version header are left out; none of them changes
// what a browser or an upstream receives.
//
// auth stands in for the bearer middleware on /api/v1/access, which the
// session-cookie routes and the catch-all proxy never pass through.
func accessMainChain(t *testing.T, svc *Service, lookup middleware.OrgLookup, auth gin.HandlerFunc) http.Handler {
	t.Helper()
	return accessMainChainFallback(t, svc, lookup, auth, true)
}

// accessMainChainFallback is accessMainChain with the default-organization
// fallback as given (DEFAULT_ORG_FALLBACK).
func accessMainChainFallback(t *testing.T, svc *Service, lookup middleware.OrgLookup, auth gin.HandlerFunc, fallback bool) http.Handler {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cfg := svc.config
	r := gin.New()
	r.Use(gin.Recovery())
	// CSRF protection, the tenant resolver and the rest are the service's
	// alone, as main.go puts them; on an application host the proxy's request
	// barrier judges writes.
	csrf := middleware.CSRFProtection(middleware.CSRFConfig{
		Enabled:       cfg.CSRFEnabled,
		TrustedDomain: cfg.CSRFTrustedDomain,
	}, zap.NewNop())
	tenant := middleware.TenantResolver(lookup, middleware.TenantResolverConfig{
		DefaultOrgFallback: fallback,
		DefaultOrgID:       middleware.DefaultOrgID,
		Logger:             zap.NewNop(),
	})
	r.Use(middleware.SecurityHeadersForEnv(cfg.IsProduction()))
	r.Use(csrf)
	r.Use(func(c *gin.Context) {
		c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if c.Request.Method == "OPTIONS" {
			c.AbortWithStatus(204)
			return
		}
		c.Next()
	})
	r.Use(HostOrganization(tenant))
	// main.go registers these beside RegisterRoutes: the service's own paths
	// that an application may serve under the same names.
	for _, path := range []string{"/health", "/metrics", "/access/health"} {
		r.GET(path, func(c *gin.Context) { c.String(http.StatusOK, "access-service") })
	}
	RegisterRoutes(r, svc, auth)
	return svc.ApplicationHandler(r, zap.NewNop(), func(c *gin.Context) { c.Next() })
}

// defaultOrgOnly is an organization lookup that knows the install's default
// organization and nothing else, for a chain whose test has no database.
type defaultOrgOnly struct{}

func (defaultOrgOnly) ByID(_ context.Context, id string) (orgctx.Org, error) {
	if id == middleware.DefaultOrgID {
		return orgctx.Org{ID: id, Slug: "default"}, nil
	}
	return orgctx.Org{}, middleware.ErrOrgNotFound
}

func (defaultOrgOnly) BySlug(_ context.Context, slug string) (orgctx.Org, error) {
	if slug == "default" {
		return orgctx.Org{ID: middleware.DefaultOrgID, Slug: slug}, nil
	}
	return orgctx.Org{}, middleware.ErrOrgNotFound
}

// refuseBearerAPI is an auth stand-in that refuses every /api/v1/access call,
// for tests that drive only the unauthenticated surface.
func refuseBearerAPI(c *gin.Context) {
	c.AbortWithStatusJSON(401, gin.H{"error": "missing authorization header"})
}
