// Package access - HTTP handlers for BrowZer management API
package access

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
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

	// The routes are read and judged before the controller is touched: a
	// route that cannot be made must not leave the service changed.
	var routes []browzerRouteWrite
	if pathFromURL != "" || vhostFromURL != "" {
		var serviceName, serviceHost string
		var servicePort int
		err := s.db.Pool.QueryRow(c.Request.Context(),
			`SELECT name, host, port FROM ziti_services WHERE ziti_id = $1 AND org_id = $2`, zitiServiceID, org.ID,
		).Scan(&serviceName, &serviceHost, &servicePort)
		if errors.Is(err, pgx.ErrNoRows) {
			c.JSON(http.StatusNotFound, gin.H{"error": "the service has no record here, so no BrowZer route was created"})
			return
		}
		if err != nil {
			apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to read the service for its BrowZer route", err), s.logger)
			return
		}
		toURL := fmt.Sprintf("http://%s:%d", serviceHost, servicePort)
		// The service's host was typed in when it was created; it is judged
		// before it becomes a route's target.
		targetPin, pinErr := judgePublishTarget(c.Request.Context(), toURL)
		if refusedJudgement(c, "host", pinErr) {
			return
		}
		if pathFromURL != "" {
			// Delete any existing route for this service, then insert fresh. The
			// delete and the insert share one transaction in writeBrowZerRoutes.
			routes = append(routes, browzerRouteWrite{
				label:       "path",
				deleteSQL:   `DELETE FROM proxy_routes WHERE ziti_service_name = $1 AND browzer_enabled = true AND org_id = $2`,
				deleteKey:   serviceName,
				matches:     `r.ziti_service_name = $2`,
				name:        fmt.Sprintf("browzer-%s", serviceName),
				description: fmt.Sprintf("BrowZer path route for %s", serviceName),
				fromURL:     pathFromURL,
				toURL:       toURL,
				serviceName: serviceName,
				targetPin:   targetPin,
			})
		}
		if vhostFromURL != "" {
			// Same replacement, keyed by the vhost route's name.
			routeName := fmt.Sprintf("browzer-vhost-%s", serviceName)
			routes = append(routes, browzerRouteWrite{
				label:       "vhost",
				deleteSQL:   `DELETE FROM proxy_routes WHERE name = $1 AND browzer_enabled = true AND org_id = $2`,
				deleteKey:   routeName,
				matches:     `r.name = $2`,
				name:        routeName,
				description: fmt.Sprintf("BrowZer vhost route for %s", serviceName),
				fromURL:     vhostFromURL,
				toURL:       toURL,
				serviceName: serviceName,
				targetPin:   targetPin,
			})
		}
	}

	// A route that would be deleted and may not be refuses the request before
	// the controller is touched; writeBrowZerRoutes looks again.
	kept, err := keptBrowZerRoute(c.Request.Context(), s.db.Pool, org.ID, routes, false)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to check the service's BrowZer routes", err), s.logger)
		return
	}
	if kept != nil {
		respondBrowZerRouteKept(c, kept, "BrowZer was not enabled on the service", "")
		return
	}

	// Get current attributes
	attrs, err := s.ziti().GetServiceRoleAttributes(c.Request.Context(), zitiServiceID)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "service not found"})
		return
	}
	originalAttrs := append([]string(nil), attrs...)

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

	// The routes are written in one transaction. When they cannot be, the
	// controller's role attributes this request added are put back, so the
	// answer and the service agree: BrowZer is not enabled.
	if failure := s.writeBrowZerRoutes(c.Request.Context(), org.ID, routes); failure != nil {
		msg := failure.msg
		if !hasBrowzer && !s.restoreBrowZerAttributes(c.Request.Context(), zitiServiceID, originalAttrs) {
			msg += "; the service's role attributes could not be restored and may still carry browzer-enabled"
		}
		if failure.kept != nil {
			respondBrowZerRouteKept(c, failure.kept, "BrowZer was not enabled on the service", strings.TrimPrefix(msg, failure.msg))
			return
		}
		if failure.hostTaken {
			respondRouteHostTaken(c, org.ID, s.routeHostTaken(c.Request.Context(), failure.host))
			return
		}
		apperrors.HandleErrorWithLogger(c, apperrors.Internal(msg, failure.err), s.logger)
		return
	}
	var routePath, routeDomain string
	if pathFromURL != "" {
		routePath = browzerPath
		s.logger.Info("Created BrowZer path route", logsafe.String("from", pathFromURL), logsafe.String("service", routes[0].serviceName))
	}
	if vhostFromURL != "" {
		routeDomain = browzerDomain
		s.logger.Info("Created BrowZer vhost route", logsafe.String("domain", browzerDomain), logsafe.String("service", routes[len(routes)-1].serviceName))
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

// browzerRouteWrite is one BrowZer route an enable request writes: the route
// it replaces, and the route itself.
type browzerRouteWrite struct {
	label       string // "path" or "vhost", for the answer
	deleteSQL   string // removes the route this one replaces; takes deleteKey and the organization
	deleteKey   string
	matches     string // deleteSQL's condition on deleteKey, over proxy_routes r
	name        string
	description string
	fromURL     string
	toURL       string
	serviceName string
	targetPin   string
}

// browzerRouteFailure is why writeBrowZerRoutes wrote nothing.
type browzerRouteFailure struct {
	msg       string // what the answer says
	err       error
	hostTaken bool              // the host is held by another route; answered 409
	host      string            // the host that is held
	kept      *browzerKeptRoute // a route that may not be deleted; answered 409
}

// writeBrowZerRoutes replaces the service's BrowZer routes in one transaction:
// every route is replaced, or none is and the previous routes stay as they were.
func (s *Service) writeBrowZerRoutes(ctx context.Context, orgID string, routes []browzerRouteWrite) *browzerRouteFailure {
	if len(routes) == 0 {
		return nil
	}
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return &browzerRouteFailure{msg: "BrowZer was not enabled on the service: its routes could not be written", err: err}
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	// Every write's delete is judged before the first: one delete may cover
	// the routes of another.
	kept, err := keptBrowZerRoute(ctx, tx, orgID, routes, true)
	if err != nil {
		return &browzerRouteFailure{msg: "BrowZer was not enabled on the service: its routes could not be checked", err: err}
	}
	if kept != nil {
		return &browzerRouteFailure{kept: kept}
	}

	for _, r := range routes {
		if _, err := tx.Exec(ctx, r.deleteSQL, r.deleteKey, orgID); err != nil {
			s.logger.Error("could not clear an existing BrowZer route; not inserting a second one",
				zap.String("route", r.label), logsafe.String("service", r.serviceName), zap.Error(err))
			return &browzerRouteFailure{msg: "BrowZer was not enabled on the service: its " + r.label + " route could not be replaced", err: err}
		}
		_, err := tx.Exec(ctx,
			`INSERT INTO proxy_routes (name, description, from_url, to_url, require_auth, enabled, priority, ziti_enabled, ziti_service_name, browzer_enabled, org_id, target_pin)
			 VALUES ($1, $2, $3, $4, true, true, 10, true, $5, true, $6, $7)`,
			r.name, r.description, r.fromURL, r.toURL, r.serviceName, orgID, r.targetPin,
		)
		if isRouteHostTaken(err) {
			return &browzerRouteFailure{hostTaken: true, host: r.fromURL, err: err}
		}
		if err != nil {
			return &browzerRouteFailure{msg: "BrowZer was not enabled on the service: its " + r.label + " route could not be created", err: err}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return &browzerRouteFailure{msg: "BrowZer was not enabled on the service: its routes could not be saved", err: err}
	}
	return nil
}

// restoreBrowZerAttributes puts a service's role attributes back as they were
// before the request patched them. It reports whether that succeeded; a failure
// is logged with the service it concerns.
func (s *Service) restoreBrowZerAttributes(ctx context.Context, zitiServiceID string, original []string) bool {
	if err := s.ziti().PatchServiceRoleAttributes(context.WithoutCancel(ctx), zitiServiceID, original); err != nil {
		s.logger.Error("BrowZer was not enabled on the service, but its role attributes could not be restored",
			logsafe.String("ziti_service_id", zitiServiceID), zap.Error(err))
		return false
	}
	return true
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

	// A route that would be deleted and may not be refuses the request before
	// the controller is touched; deleteServiceBrowZerRoutes looks again.
	var serviceName string
	err = s.db.Pool.QueryRow(c.Request.Context(),
		`SELECT name FROM ziti_services WHERE ziti_id = $1 AND org_id = $2`, zitiServiceID, org.ID,
	).Scan(&serviceName)
	recorded := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to read the service", err), s.logger)
		return
	}
	const refused = "BrowZer was not disabled on the service"
	if recorded {
		kept, err := keptBrowZerRoute(c.Request.Context(), s.db.Pool, org.ID, serviceBrowZerRoutes(serviceName), false)
		if err != nil {
			apperrors.HandleErrorWithLogger(c, apperrors.Internal("Failed to check the service's BrowZer routes", err), s.logger)
			return
		}
		if kept != nil {
			respondBrowZerRouteKept(c, kept, refused, "")
			return
		}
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
	if recorded {
		// BrowZer has already been taken off the service on the controller.
		// This route row is what RegenerateConfigs (immediately below) reads to
		// build the BrowZer target list, so a discarded error here republishes
		// the service in the BrowZer config after the API said BrowZer was
		// disabled on it -- the network changed, the record did not, and the
		// generated config follows the record.
		kept, delErr := s.deleteServiceBrowZerRoutes(c.Request.Context(), org.ID, serviceName)
		if kept != nil {
			note := ""
			if !s.restoreBrowZerAttributes(c.Request.Context(), zitiServiceID, attrs) {
				note = " The service's role attributes could not be restored and may lack browzer-enabled."
			}
			respondBrowZerRouteKept(c, kept, refused, note)
			return
		}
		if delErr != nil {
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
