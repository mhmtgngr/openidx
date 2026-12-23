// Package access - HTTP handlers for BrowZer management API
package access

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	apperrors "github.com/openidx/openidx/internal/common/errors"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// handleBrowZerStatus returns the current BrowZer configuration state. The
// configuration exists once for the install; the ids of the controller objects
// it created (the JWT signer, the auth, dial and edge-router policies) are the
// install's, so anyone but an install administrator gets whether BrowZer is on
// and where its bootstrapper answers, and nothing else.
func (s *Service) handleBrowZerStatus(c *gin.Context) {
	view, ok := s.zitiViewFor(c)
	if !ok {
		return
	}
	if s.ziti() == nil {
		c.JSON(http.StatusOK, gin.H{
			"enabled": false,
			"reason":  "ziti not initialized",
		})
		return
	}

	cfg, err := s.ziti().GetBrowZerConfig(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusOK, gin.H{
			"enabled":          false,
			"configured":       false,
			"bootstrapper_url": "http://localhost:1408",
		})
		return
	}
	if !view.install {
		c.JSON(http.StatusOK, gin.H{"enabled": cfg.Enabled, "bootstrapper_url": cfg.BootstrapperURL})
		return
	}

	c.JSON(http.StatusOK, cfg)
}

// handleEnableBrowZer creates all BrowZer resources on the Ziti controller
func (s *Service) handleEnableBrowZer(c *gin.Context) {
	if s.refuseBrowZerWhileOff(c) {
		return
	}
	if s.ziti() == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ziti not initialized"})
		return
	}

	err := s.ziti().BootstrapBrowZer(
		c.Request.Context(),
		s.oauthIssuer,
		s.oauthJWKSURL,
		s.config.BrowZerClientID,
	)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to enable BrowZer", err), s.logger)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "BrowZer enabled"})
}

// handleDisableBrowZer removes BrowZer resources from the Ziti controller
func (s *Service) handleDisableBrowZer(c *gin.Context) {
	if s.ziti() == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ziti not initialized"})
		return
	}

	err := s.ziti().DisableBrowZer(c.Request.Context())
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to disable BrowZer", err), s.logger)
		return
	}

	c.JSON(http.StatusOK, gin.H{"message": "BrowZer disabled"})
}

// handleEnableBrowZerOnService adds the "browzer-enabled" role attribute to a Ziti service
// and optionally creates a proxy_route for path-based BrowZer access. The
// attribute publishes the service to every BrowZer user of the install, so an
// organization's admin publishes only the organization's own services.
func (s *Service) handleEnableBrowZerOnService(c *gin.Context) {
	if s.refuseBrowZerWhileOff(c) {
		return
	}
	if s.ziti() == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ziti not initialized"})
		return
	}

	zitiServiceID := c.Param("id")

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	if !s.browzerServiceAllowed(c, zitiServiceID) {
		return
	}

	// Parse optional path and/or domain from request body
	var body struct {
		Path   string `json:"path"`
		Domain string `json:"domain"`
	}
	_ = c.ShouldBindJSON(&body)
	browzerPath := strings.TrimSpace(body.Path)
	browzerDomain := strings.TrimSpace(body.Domain)
	if browzerPath != "" && !strings.HasPrefix(browzerPath, "/") {
		browzerPath = "/" + browzerPath
	}
	pathFromURL := ""
	if browzerPath != "" {
		domain := "browzer.localtest.me"
		if s.browzerTargetManager != nil {
			if d := s.browzerTargetManager.GetDomain(); d != "" {
				domain = d
			}
		}
		pathFromURL = fmt.Sprintf("http://%s%s", domain, browzerPath)
	}
	vhostFromURL := ""
	if browzerDomain != "" {
		vhostFromURL = fmt.Sprintf("http://%s/", browzerDomain)
	}

	// A host is served by one enabled route in the whole installation. The
	// routes this may create are checked before anything changes: a host held
	// by another organization, or by a route of this organization other than
	// this service's own BrowZer route (which is replaced below), refuses the
	// request.
	if pathFromURL != "" || vhostFromURL != "" {
		var serviceName string
		if err := s.db.Pool.QueryRow(c.Request.Context(),
			`SELECT name FROM ziti_services WHERE ziti_id = $1 AND org_id = $2`, zitiServiceID, org.ID,
		).Scan(&serviceName); err == nil {
			for _, fromURL := range []string{pathFromURL, vhostFromURL} {
				if fromURL == "" {
					continue
				}
				holder, herr := s.enabledRouteOnHost(c.Request.Context(), fromURL)
				if herr != nil {
					apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to check the BrowZer route's host", herr), s.logger)
					return
				}
				if holder != nil && !(holder.OrgID == org.ID && holder.BrowZer && holder.ZitiServiceName == serviceName) {
					respondRouteHostTaken(c, org.ID, &routeHostTakenError{Holder: holder})
					return
				}
			}
		}
	}

	// Get current attributes
	attrs, err := s.ziti().GetServiceRoleAttributes(c.Request.Context(), zitiServiceID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "service not found"})
		return
	}

	// Add browzer-enabled if not present
	hasBrowzer := false
	for _, a := range attrs {
		if a == "browzer-enabled" {
			hasBrowzer = true
			break
		}
	}
	if !hasBrowzer {
		attrs = append(attrs, "browzer-enabled")
	}

	if err := s.ziti().PatchServiceRoleAttributes(c.Request.Context(), zitiServiceID, attrs); err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to enable BrowZer on service", err), s.logger)
		return
	}

	// If a path was provided, create/update a proxy_route for path-based BrowZer routing
	var routePath string
	if browzerPath != "" {
		routePath = browzerPath

		// Look up the service details from the database
		var serviceName, serviceHost string
		var servicePort int
		err := s.db.Pool.QueryRow(c.Request.Context(),
			`SELECT name, host, port FROM ziti_services WHERE ziti_id = $1 AND org_id = $2`, zitiServiceID, org.ID,
		).Scan(&serviceName, &serviceHost, &servicePort)
		if err != nil {
			s.logger.Warn("Could not look up service details for BrowZer path route", zap.Error(err))
		} else {
			fromURL := pathFromURL
			toURL := fmt.Sprintf("http://%s:%d", serviceHost, servicePort)
			routeName := fmt.Sprintf("browzer-%s", serviceName)

			// The service's host was typed in when it was created; it is judged
			// before it becomes a route's target.
			targetPin, pinErr := judgePublishTarget(c.Request.Context(), toURL)
			if answerTargetRefused(c, "host", pinErr) {
				return
			}

			// Delete any existing route for this service, then insert fresh.
			//
			// The delete used to be unchecked, and from_url carries no unique
			// constraint: a failed delete followed by a successful insert
			// leaves two BrowZer routes for the same service, with no defined
			// winner in the route table or in the generated BrowZer config.
			// Refuse to insert rather than create the ambiguity.
			if _, delErr := s.db.Pool.Exec(c.Request.Context(),
				`DELETE FROM proxy_routes WHERE ziti_service_name = $1 AND browzer_enabled = true AND org_id = $2`,
				serviceName, org.ID); delErr != nil {
				s.logger.Error("could not clear the existing BrowZer path route; not inserting a second one",
					logsafe.String("service", serviceName), zap.Error(delErr))
				apperrors.HandleErrorWithLogger(c, apperrors.Internal(
					"BrowZer was enabled on the service, but its path route could not be replaced", delErr), s.logger)
				return
			}
			_, dbErr := s.db.Pool.Exec(c.Request.Context(),
				`INSERT INTO proxy_routes (name, description, from_url, to_url, require_auth, enabled, priority, ziti_enabled, ziti_service_name, browzer_enabled, org_id, target_pin)
				 VALUES ($1, $2, $3, $4, true, true, 10, true, $5, true, $6, $7)`,
				routeName, fmt.Sprintf("BrowZer path route for %s", serviceName), fromURL, toURL, serviceName, org.ID, targetPin,
			)
			if isRouteHostTaken(dbErr) {
				respondRouteHostTaken(c, org.ID, s.routeHostTaken(c.Request.Context(), fromURL))
				return
			}
			if dbErr != nil {
				s.logger.Warn("Failed to create BrowZer path route", zap.Error(dbErr))
			} else {
				s.logger.Info("Created BrowZer path route",
					zap.String("from", fromURL), zap.String("to", toURL), zap.String("service", serviceName))
			}
		}
	}

	// If a domain was provided, create/update a proxy_route for vhost-based BrowZer routing
	var routeDomain string
	if browzerDomain != "" {
		routeDomain = browzerDomain

		var serviceName, serviceHost string
		var servicePort int
		err := s.db.Pool.QueryRow(c.Request.Context(),
			`SELECT name, host, port FROM ziti_services WHERE ziti_id = $1 AND org_id = $2`, zitiServiceID, org.ID,
		).Scan(&serviceName, &serviceHost, &servicePort)
		if err != nil {
			s.logger.Warn("Could not look up service details for BrowZer vhost route", zap.Error(err))
		} else {
			fromURL := vhostFromURL
			toURL := fmt.Sprintf("http://%s:%d", serviceHost, servicePort)
			routeName := fmt.Sprintf("browzer-vhost-%s", serviceName)

			// The service's host was typed in when it was created; it is judged
			// before it becomes a route's target.
			targetPin, pinErr := judgePublishTarget(c.Request.Context(), toURL)
			if answerTargetRefused(c, "host", pinErr) {
				return
			}

			// Same replacement, same reason: two vhost routes for one domain
			// is not a state the router or the BrowZer config can resolve.
			if _, delErr := s.db.Pool.Exec(c.Request.Context(),
				`DELETE FROM proxy_routes WHERE name = $1 AND browzer_enabled = true AND org_id = $2`,
				routeName, org.ID); delErr != nil {
				s.logger.Error("could not clear the existing BrowZer vhost route; not inserting a second one",
					logsafe.String("service", serviceName), zap.Error(delErr))
				apperrors.HandleErrorWithLogger(c, apperrors.Internal(
					"BrowZer was enabled on the service, but its vhost route could not be replaced", delErr), s.logger)
				return
			}
			_, dbErr := s.db.Pool.Exec(c.Request.Context(),
				`INSERT INTO proxy_routes (name, description, from_url, to_url, require_auth, enabled, priority, ziti_enabled, ziti_service_name, browzer_enabled, org_id, target_pin)
				 VALUES ($1, $2, $3, $4, true, true, 10, true, $5, true, $6, $7)`,
				routeName, fmt.Sprintf("BrowZer vhost route for %s", serviceName), fromURL, toURL, serviceName, org.ID, targetPin,
			)
			if isRouteHostTaken(dbErr) {
				respondRouteHostTaken(c, org.ID, s.routeHostTaken(c.Request.Context(), fromURL))
				return
			}
			if dbErr != nil {
				s.logger.Warn("Failed to create BrowZer vhost route", zap.Error(dbErr))
			} else {
				s.logger.Info("Created BrowZer vhost route",
					zap.String("domain", browzerDomain), zap.String("to", toURL), zap.String("service", serviceName))
			}
		}
	}

	// Regenerate BrowZer configs synchronously (the proxy_routes rows above are
	// already committed). RegenerateConfigs serializes + writes both files
	// atomically under one lock, so concurrent toggles can't clobber each other.
	if s.browzerTargetManager != nil {
		if err := s.browzerTargetManager.RegenerateConfigs(c.Request.Context()); err != nil {
			s.logger.Warn("Failed to regenerate BrowZer configs", zap.Error(err))
		}
	}

	s.enqueueReconcile()

	resp := gin.H{"message": "BrowZer enabled on service", "role_attributes": attrs}
	if routePath != "" {
		resp["browzer_path"] = routePath
	}
	if routeDomain != "" {
		resp["browzer_domain"] = routeDomain
	}
	c.JSON(http.StatusOK, resp)
}

// handleDisableBrowZerOnService removes the "browzer-enabled" role attribute from a Ziti service
func (s *Service) handleDisableBrowZerOnService(c *gin.Context) {
	if s.ziti() == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "ziti not initialized"})
		return
	}

	zitiServiceID := c.Param("id")

	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	if !s.browzerServiceAllowed(c, zitiServiceID) {
		return
	}

	attrs, err := s.ziti().GetServiceRoleAttributes(c.Request.Context(), zitiServiceID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "service not found"})
		return
	}

	// Remove browzer-enabled
	filtered := make([]string, 0, len(attrs))
	for _, a := range attrs {
		if a != "browzer-enabled" {
			filtered = append(filtered, a)
		}
	}

	if err := s.ziti().PatchServiceRoleAttributes(c.Request.Context(), zitiServiceID, filtered); err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to disable BrowZer on service", err), s.logger)
		return
	}

	// Clean up any BrowZer proxy_route for this service
	var serviceName string
	if err := s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT name FROM ziti_services WHERE ziti_id = $1 AND org_id = $2`, zitiServiceID, org.ID,
	).Scan(&serviceName); err == nil {
		// BrowZer has already been taken off the service on the controller.
		// This route row is what RegenerateConfigs (immediately below) reads to
		// build the BrowZer target list, so a discarded error here republishes
		// the service in the BrowZer config after the API said BrowZer was
		// disabled on it -- the network changed, the record did not, and the
		// generated config follows the record.
		if _, delErr := s.db.Pool.Exec(c.Request.Context(),
			`DELETE FROM proxy_routes WHERE ziti_service_name = $1 AND browzer_enabled = true AND org_id = $2`,
			serviceName, org.ID); delErr != nil {
			s.logger.Error("BrowZer was disabled on the service but its route row was not removed; "+
				"the regenerated BrowZer config will still publish it",
				logsafe.String("service", serviceName), zap.Error(delErr))
			apperrors.HandleErrorWithLogger(c, apperrors.Internal(
				"BrowZer was disabled on the service, but its route could not be removed; "+
					"the service is still published to BrowZer", delErr), s.logger)
			return
		}
	}

	// Regenerate BrowZer configs synchronously (the proxy_routes cleanup above is
	// already committed). RegenerateConfigs serializes + writes both files atomically.
	if s.browzerTargetManager != nil {
		if err := s.browzerTargetManager.RegenerateConfigs(c.Request.Context()); err != nil {
			s.logger.Warn("Failed to regenerate BrowZer configs", zap.Error(err))
		}
	}

	s.enqueueReconcile()

	c.JSON(http.StatusOK, gin.H{"message": "BrowZer disabled on service", "role_attributes": filtered})
}

// browzerServiceAllowed decides whether the caller may turn BrowZer on or off
// for a controller service: an install administrator for any, anyone else for
// one of their organization's services. It writes the refusal -- the 404 an
// unknown service gets -- and returns false otherwise. It runs before the
// controller is touched: the toggles rewrite the service's role attributes
// there, whoever owns it.
func (s *Service) browzerServiceAllowed(c *gin.Context, zitiServiceID string) bool {
	view, ok := s.zitiViewFor(c)
	if !ok {
		return false
	}
	if view.install {
		return true
	}
	owned, err := s.ownsZitiService(c.Request.Context(), view.orgID, zitiServiceID)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("read the organization's Ziti services", err), s.logger)
		return false
	}
	if !owned {
		c.JSON(http.StatusNotFound, gin.H{"error": "service not found"})
		return false
	}
	return true
}
