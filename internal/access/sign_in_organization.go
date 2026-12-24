package access

// A PERSON OF ANOTHER ORGANIZATION IS GIVEN NO SESSION ON A ROUTE.
//
// A proxy session belongs to the organization of the route it is signed in on,
// and carries the roles of the access token the code exchange returned. Those
// roles were read in the organization the token names (org_id). Where the two
// differ, the route's allowed_roles would be matched against another
// organization's roles of the same names.

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/appaccess"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/middleware"
)

// otherOrganizationError is createSession refusing a token whose organization
// is not the route's.
type otherOrganizationError struct {
	route        *ProxyRoute
	userID       string
	organization string // the token's org_id; empty when it names none
}

func (e *otherOrganizationError) Error() string {
	return "the signed-in person's organization is not the route's"
}

// tokenInOrganization refuses claims whose org_id is not the route's
// organization. A token that names none is in no organization, and is refused.
func tokenInOrganization(claims map[string]interface{}, route *ProxyRoute) error {
	org, _ := claims[middleware.OrgIDClaim].(string)
	if org != "" && strings.EqualFold(org, route.OrgID) {
		return nil
	}
	userID, _ := claims["sub"].(string)
	return &otherOrganizationError{route: route, userID: userID, organization: org}
}

// refuseOtherOrganization answers the callback 403 and records the refusal in
// the route's organization.
func (s *Service) refuseOtherOrganization(c *gin.Context, e *otherOrganizationError) {
	details := map[string]interface{}{
		"reason":              "other_organization",
		"host":                c.Request.Host,
		"person_organization": e.organization,
		"user_id":             e.userID,
	}
	s.logger.Warn("sign-in refused: the person's organization is not the route's",
		logsafe.String("host", c.Request.Host), zap.String("route_id", e.route.ID),
		logsafe.String("user_id", e.userID), logsafe.String("person_organization", e.organization))
	ctx, err := s.withRouteOrganization(c.Request.Context(), e.route)
	if err != nil {
		s.logger.Error("the refused sign-in could not be recorded", zap.String("route_id", e.route.ID), zap.Error(err))
	} else {
		original := c.Request
		c.Request = original.WithContext(ctx)
		s.logAuditEvent(c, "proxy_access_denied", e.route.ID, "proxy_route", details)
		c.Request = original
		if s.auditService != nil {
			if err := s.auditService.RecordEvent(ctx, appaccess.SourceProxy, "proxy_access_denied",
				e.route.ID, e.userID, c.ClientIP(), details); err != nil {
				s.logger.Warn("refused sign-in record not written", zap.String("route_id", e.route.ID), zap.Error(err))
			}
		}
	}
	c.JSON(http.StatusForbidden, gin.H{
		"error": "this account belongs to another organization than this application",
		"code":  "organization_mismatch",
	})
}
