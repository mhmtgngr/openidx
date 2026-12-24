package access

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// WHERE APPLICATION ASSIGNMENT IS A VERDICT, NOT A REPORT.
//
// A published application admits only the people assigned to it, on every
// install: the mark a publish path leaves on its route (requires_application,
// migration 272) makes assignment bind whatever ACCESS_ASSIGNMENT_ENFORCE
// says. The flag keeps its meaning for everything else. Every decision point
// asks here rather than reading the flag.

// assignmentBindsFor is the rule itself, for a caller that holds the flag and
// the route's mark rather than a Service and a route (the Ziti reconciler).
func assignmentBindsFor(flag, requiresApplication bool) bool {
	return flag || requiresApplication
}

// assignmentBinds reports whether assignment binds for route.
func (s *Service) assignmentBinds(route *ProxyRoute) bool {
	return assignmentBindsFor(s.config != nil && s.config.AccessAssignmentEnforce,
		route != nil && route.RequiresApplication)
}

// routeApplication is appForRoute for an enforcement point. A failed lookup is
// not "no application": where assignment binds, nothing can be decided, so the
// request is answered 503 and ok is false. Elsewhere the route's own rules
// decide it, as they always have.
func (s *Service) routeApplication(c *gin.Context, route *ProxyRoute) (appID, orgID string, ok bool) {
	appID, orgID, err := s.lookupRouteApp(c.Request.Context(), route.ID)
	if err != nil && s.assignmentBinds(route) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "access could not be verified"})
		return "", "", false
	}
	return appID, orgID, true
}

// assignmentBindsApp reports whether assignment binds for the application: by
// the flag, or because the route it is linked to carries the mark.
func (s *Service) assignmentBindsApp(ctx context.Context, appID, orgID string) bool {
	if s.config != nil && s.config.AccessAssignmentEnforce {
		return true
	}
	var marked bool
	err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx), `
		SELECT EXISTS (SELECT 1 FROM applications a JOIN proxy_routes r ON r.id = a.route_id AND r.org_id = a.org_id
		                WHERE a.id::text = $1 AND a.org_id = $2 AND r.requires_application)`,
		appID, orgID).Scan(&marked)
	if err != nil {
		// Unknown is answered as binding: the answer must not promise access
		// the proxy may refuse.
		s.logger.Warn("could not read whether assignment binds for an application", zap.Error(err))
		return true
	}
	return marked
}
