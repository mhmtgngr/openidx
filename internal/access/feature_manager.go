// Package access provides feature management for unified service-based control
package access

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/common/secretcrypt"
)

// FeatureName represents a toggleable feature
type FeatureName string

const (
	FeatureZiti      FeatureName = "ziti"
	FeatureBrowZer   FeatureName = "browzer"
	FeatureGuacamole FeatureName = "guacamole"
)

// FeatureStatus represents the current status of a feature
type FeatureStatus string

const (
	FeatureStatusDisabled FeatureStatus = "disabled"
	FeatureStatusEnabled  FeatureStatus = "enabled"
	FeatureStatusPending  FeatureStatus = "pending"
	FeatureStatusError    FeatureStatus = "error"
)

// HealthStatus represents the health of a feature
type HealthStatus string

const (
	HealthStatusUnknown   HealthStatus = "unknown"
	HealthStatusHealthy   HealthStatus = "healthy"
	HealthStatusDegraded  HealthStatus = "degraded"
	HealthStatusUnhealthy HealthStatus = "unhealthy"
)

// ServiceFeature represents a feature attached to a service/route
type ServiceFeature struct {
	ID              string                 `json:"id"`
	RouteID         string                 `json:"route_id"`
	FeatureName     FeatureName            `json:"feature_name"`
	Enabled         bool                   `json:"enabled"`
	Config          map[string]interface{} `json:"config"`
	ResourceIDs     map[string]string      `json:"resource_ids"`
	Status          FeatureStatus          `json:"status"`
	ErrorMessage    string                 `json:"error_message,omitempty"`
	LastHealthCheck *time.Time             `json:"last_health_check,omitempty"`
	HealthStatus    HealthStatus           `json:"health_status"`
	EnabledAt       *time.Time             `json:"enabled_at,omitempty"`
	EnabledBy       string                 `json:"enabled_by,omitempty"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// ServiceStatus represents the complete status of a service with all features
type ServiceStatus struct {
	RouteID       string                          `json:"route_id"`
	RouteName     string                          `json:"route_name"`
	RouteType     string                          `json:"route_type"`
	Features      map[FeatureName]*ServiceFeature `json:"features"`
	OverallHealth HealthStatus                    `json:"overall_health"`
	LastUpdated   time.Time                       `json:"last_updated"`
}

// FeatureConfig contains configuration for enabling a feature
type FeatureConfig struct {
	// Ziti config
	ZitiServiceName string `json:"ziti_service_name,omitempty"`
	ZitiHost        string `json:"ziti_host,omitempty"`
	ZitiPort        int    `json:"ziti_port,omitempty"`

	// Guacamole config. The password is stored sealed (storedConfigJSON) and
	// never returned (redactFeatureConfig).
	GuacamoleProtocol string `json:"guacamole_protocol,omitempty"`
	GuacamoleHost     string `json:"guacamole_host,omitempty"`
	GuacamolePort     int    `json:"guacamole_port,omitempty"`
	GuacamoleUsername string `json:"guacamole_username,omitempty"`
	GuacamolePassword string `json:"guacamole_password,omitempty"`
}

// The keys a stored feature config carries its secret under, and the flag a
// reader gets in its place.
const (
	guacamolePasswordKey    = "guacamole_password"
	guacamolePasswordSetKey = "guacamole_password_set"
)

// FeatureManager handles feature toggle operations
type FeatureManager struct {
	db                   *database.PostgresDB
	logger               *zap.Logger
	zitiProvider         *ZitiProvider
	guacamoleClient      *GuacamoleClient
	browzerTargetManager *BrowZerTargetManager
	// reconcilerEnabled reports whether the Ziti reconciler owns all
	// controller-side Ziti mutations (service/policy/hosting create + teardown).
	// When true the enable/disable toggle only writes the proxy_routes flags and
	// leaves convergence to the reconciler (the handler triggers it via
	// enqueueReconcile). See SetReconcilerEnabled.
	reconcilerEnabled atomic.Bool
	// cipher seals the secret a stored feature config carries (the Guacamole
	// password). It is the access service's ENCRYPTION_KEY cipher, set by
	// Service.SetFeatureManager; nil stores the secret as given.
	cipher *secretcrypt.Cipher
}

// ziti returns the live OpenZiti manager (nil when disconnected).
func (fm *FeatureManager) ziti() *ZitiManager { return fm.zitiProvider.Get() }

// NewFeatureManager creates a new FeatureManager
func NewFeatureManager(db *database.PostgresDB, logger *zap.Logger) *FeatureManager {
	return &FeatureManager{
		db:     db,
		logger: logger.With(zap.String("component", "feature_manager")),
	}
}

// SetZitiProvider wires the shared provider.
func (fm *FeatureManager) SetZitiProvider(p *ZitiProvider) { fm.zitiProvider = p }

// SetZitiManager installs a manager into the provider (compat shim for tests).
func (fm *FeatureManager) SetZitiManager(zm *ZitiManager) {
	if fm.zitiProvider == nil {
		fm.zitiProvider = NewZitiProvider()
	}
	fm.zitiProvider.Store(zm)
}

// SetGuacamoleClient sets the Guacamole client
func (fm *FeatureManager) SetGuacamoleClient(gc *GuacamoleClient) {
	fm.guacamoleClient = gc
}

// SetSecretCipher sets the cipher stored feature secrets are sealed with.
func (fm *FeatureManager) SetSecretCipher(c *secretcrypt.Cipher) { fm.cipher = c }

// SetBrowZerTargetManager sets the BrowZer target manager for config file generation
func (fm *FeatureManager) SetBrowZerTargetManager(btm *BrowZerTargetManager) {
	fm.browzerTargetManager = btm
}

// SetReconcilerEnabled tells the feature manager that the Ziti reconciler owns
// every controller-side Ziti mutation. When true, EnableFeature/DisableFeature
// only write the proxy_routes flags (ziti_enabled / browzer_enabled /
// ziti_service_name) and defer service/policy/hosting create + teardown to the
// reconciler — the handler triggers a converge via enqueueReconcile. This
// eliminates the imperative-vs-reconciler conflict that double-hosted services
// (SDK edge terminator + router tunnel terminator) and 502'd the route.
func (fm *FeatureManager) SetReconcilerEnabled(v bool) { fm.reconcilerEnabled.Store(v) }

// routeOrg resolves the caller's organization and proves the route belongs to
// it. Every entry point that reads or writes service_features goes through this
// first: v40 gave the table no tenant column and the enable path was the only
// one that happened to check, through validateRouteTypeCompatibility's
// org-scoped route lookup. Disable read and wrote the same rows by route id
// alone, so the same switch was guarded on the way on and open on the way off.
func (fm *FeatureManager) routeOrg(ctx context.Context, routeID string) (string, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return "", err
	}
	var exists bool
	if err := fm.db.Pool.QueryRow(ctx,
		`SELECT true FROM proxy_routes WHERE id = $1 AND org_id = $2`,
		routeID, org.ID).Scan(&exists); err != nil {
		return "", fmt.Errorf("route not found")
	}
	return org.ID, nil
}

// EnableFeature enables a feature on a route
func (fm *FeatureManager) EnableFeature(ctx context.Context, routeID string, feature FeatureName, config *FeatureConfig, userID string) error {
	orgID, err := fm.routeOrg(ctx, routeID)
	if err != nil {
		return err
	}

	// Validate dependencies
	if err := fm.validateFeatureDependencies(ctx, routeID, orgID, feature); err != nil {
		return fmt.Errorf("dependency check failed: %w", err)
	}

	// Validate route type compatibility
	if err := fm.validateRouteTypeCompatibility(ctx, routeID, orgID, feature); err != nil {
		return fmt.Errorf("route type incompatible: %w", err)
	}

	// Get or create feature record
	featureRecord, err := fm.getOrCreateFeature(ctx, routeID, orgID, feature)
	if err != nil {
		return fmt.Errorf("failed to get/create feature: %w", err)
	}

	// If already enabled, return
	if featureRecord.Enabled {
		return nil
	}

	if feature == FeatureGuacamole {
		if config, err = fm.prepareGuacamoleConfig(ctx, routeID, orgID, featureRecord.ID, config); err != nil {
			return err
		}
	}
	// Sealed before anything is provisioned, so a failure here leaves no
	// broker connection behind that the record does not describe.
	configJSON, err := fm.storedConfigJSON(config)
	if err != nil {
		return fmt.Errorf("failed to seal the feature's secrets: %w", err)
	}

	// Set status to pending while provisioning
	if err := fm.updateFeatureStatus(ctx, featureRecord.ID, orgID, FeatureStatusPending, ""); err != nil {
		return err
	}

	// Provision the feature
	resourceIDs, err := fm.provisionFeature(ctx, routeID, orgID, feature, config)
	if err != nil {
		fm.updateFeatureStatus(ctx, featureRecord.ID, orgID, FeatureStatusError, err.Error())
		return fmt.Errorf("failed to provision feature: %w", err)
	}

	// Update feature record
	resourceJSON, _ := json.Marshal(resourceIDs)
	now := time.Now()

	// Convert empty userID to nil for UUID column compatibility
	var enabledBy interface{}
	if userID != "" {
		enabledBy = userID
	}

	_, err = fm.db.Pool.Exec(ctx, `
		UPDATE service_features
		SET enabled = true,
		    config = $1,
		    resource_ids = $2,
		    status = $3,
		    error_message = NULL,
		    enabled_at = $4,
		    enabled_by = $5,
		    updated_at = NOW()
		WHERE id = $6 AND org_id = $7
	`, configJSON, resourceJSON, FeatureStatusEnabled, now, enabledBy, featureRecord.ID, orgID)

	if err != nil {
		return fmt.Errorf("failed to update feature record: %w", err)
	}

	// Update the proxy_route table for backward compatibility
	if err := fm.syncRouteFlags(ctx, routeID, orgID, feature, true, resourceIDs); err != nil {
		fm.logger.Warn("Failed to sync route flags", zap.Error(err))
	}

	// Regenerate BrowZer configs now that the route flags are committed (so
	// queryBrowZerRoutes sees the new state). Synchronous + serialized — see
	// regenerateBrowZerConfigs.
	fm.regenerateBrowZerConfigs(ctx, feature)

	fm.logger.Info("Feature enabled",
		zap.String("route_id", routeID),
		zap.String("feature", string(feature)),
		zap.String("user_id", userID))

	return nil
}

// DisableFeature disables a feature on a route.
//
// The route-ownership check is the first statement on purpose. Before v162 this
// path had none: getDependentFeatures, getFeature and deprovisionFeature all
// addressed the row by route id alone, and deprovisionFeature for the Ziti
// feature calls DeleteService against the controller with the ziti_service_id
// it finds there. So naming another organization's route id deleted their
// overlay service — while syncRouteFlags, the one statement here that was
// org-scoped, matched no row and left proxy_routes.ziti_enabled true, so their
// console went on reporting the route as Ziti-protected.
func (fm *FeatureManager) DisableFeature(ctx context.Context, routeID string, feature FeatureName) error {
	orgID, err := fm.routeOrg(ctx, routeID)
	if err != nil {
		return err
	}

	// Check for dependent features that need to be disabled first
	dependents, err := fm.getDependentFeatures(ctx, routeID, orgID, feature)
	if err != nil {
		return fmt.Errorf("failed to check dependents: %w", err)
	}

	// Disable dependents first (cascade)
	for _, dep := range dependents {
		fm.logger.Info("Cascading disable to dependent feature",
			zap.String("feature", string(dep)),
			zap.String("route_id", routeID))
		if err := fm.DisableFeature(ctx, routeID, dep); err != nil {
			return fmt.Errorf("failed to disable dependent feature %s: %w", dep, err)
		}
	}

	// Get feature record
	featureRecord, err := fm.getFeature(ctx, routeID, orgID, feature)
	if err != nil {
		return fmt.Errorf("feature not found: %w", err)
	}

	if !featureRecord.Enabled {
		return nil // Already disabled
	}

	// Deprovision resources
	if err := fm.deprovisionFeature(ctx, routeID, feature, featureRecord.ResourceIDs); err != nil {
		fm.logger.Warn("Failed to deprovision feature (continuing)", zap.Error(err))
	}

	// Update feature record
	_, err = fm.db.Pool.Exec(ctx, `
		UPDATE service_features
		SET enabled = false,
		    status = $1,
		    error_message = NULL,
		    resource_ids = '{}',
		    updated_at = NOW()
		WHERE id = $2 AND org_id = $3
	`, FeatureStatusDisabled, featureRecord.ID, orgID)

	if err != nil {
		return fmt.Errorf("failed to update feature record: %w", err)
	}

	// Update the proxy_route table for backward compatibility
	if err := fm.syncRouteFlags(ctx, routeID, orgID, feature, false, nil); err != nil {
		fm.logger.Warn("Failed to sync route flags", zap.Error(err))
	}

	// Regenerate BrowZer configs now that the route flags are committed.
	fm.regenerateBrowZerConfigs(ctx, feature)

	fm.logger.Info("Feature disabled",
		zap.String("route_id", routeID),
		zap.String("feature", string(feature)))

	return nil
}

// regenerateBrowZerConfigs rewrites the BrowZer bootstrapper target + nginx
// router configs to match the current committed proxy_routes state. Only the
// Ziti/BrowZer features affect those configs (queryBrowZerRoutes gates on both
// ziti_enabled and browzer_enabled), so it's a no-op for other features.
//
// Must be called AFTER syncRouteFlags commits, synchronously: the regeneration
// query reads the proxy_routes flags, so running it before the commit (as the
// old fire-and-forget goroutine did, spawned inside provision/deprovisionFeature)
// races the commit and intermittently writes empty configs.
func (fm *FeatureManager) regenerateBrowZerConfigs(ctx context.Context, feature FeatureName) {
	if fm.browzerTargetManager == nil {
		return
	}
	if feature != FeatureBrowZer && feature != FeatureZiti {
		return
	}
	if err := fm.browzerTargetManager.RegenerateConfigs(ctx); err != nil {
		fm.logger.Warn("Failed to regenerate BrowZer configs", zap.Error(err))
	}
}

// GetServiceStatus returns the complete status of a service
func (fm *FeatureManager) GetServiceStatus(ctx context.Context, routeID string) (*ServiceStatus, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	orgID := org.ID

	// Get route info
	var routeName, routeType string
	err = fm.db.Pool.QueryRow(ctx,
		`SELECT name, COALESCE(route_type, 'http') FROM proxy_routes WHERE id = $1 AND org_id = $2`,
		routeID, orgID).Scan(&routeName, &routeType)
	if err != nil {
		return nil, fmt.Errorf("route not found: %w", err)
	}

	status := &ServiceStatus{
		RouteID:       routeID,
		RouteName:     routeName,
		RouteType:     routeType,
		Features:      make(map[FeatureName]*ServiceFeature),
		OverallHealth: HealthStatusHealthy,
		LastUpdated:   time.Now(),
	}

	// Get all features for this route
	rows, err := fm.db.Pool.Query(ctx, `
		SELECT id, route_id, feature_name, COALESCE(enabled, false), config, resource_ids,
		       COALESCE(status, 'disabled'), error_message, last_health_check,
		       COALESCE(health_status, 'unknown'),
		       enabled_at, enabled_by, created_at, updated_at
		FROM service_features
		WHERE route_id = $1 AND org_id = $2
	`, routeID, orgID)
	if err != nil {
		return nil, fmt.Errorf("failed to query features: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var f ServiceFeature
		var featureName string
		var configJSON, resourceJSON []byte
		var errorMsg, enabledBy *string
		var lastHealthCheck, enabledAt *time.Time
		var healthStatus, featureStatus string

		err := rows.Scan(&f.ID, &f.RouteID, &featureName, &f.Enabled,
			&configJSON, &resourceJSON, &featureStatus, &errorMsg,
			&lastHealthCheck, &healthStatus, &enabledAt, &enabledBy,
			&f.CreatedAt, &f.UpdatedAt)
		if err != nil {
			// A dropped row here reads on the console as "this feature is not
			// configured on this route", which is the opposite of what a scan
			// failure means. Say so rather than swallowing it.
			fm.logger.Warn("service feature row skipped",
				zap.String("route_id", routeID), zap.Error(err))
			continue
		}

		f.FeatureName = FeatureName(featureName)
		f.Status = FeatureStatus(featureStatus)
		f.HealthStatus = HealthStatus(healthStatus)
		if errorMsg != nil {
			f.ErrorMessage = *errorMsg
		}
		if lastHealthCheck != nil {
			f.LastHealthCheck = lastHealthCheck
		}
		if enabledAt != nil {
			f.EnabledAt = enabledAt
		}
		if enabledBy != nil {
			f.EnabledBy = *enabledBy
		}

		json.Unmarshal(configJSON, &f.Config)
		redactFeatureConfig(f.Config)
		json.Unmarshal(resourceJSON, &f.ResourceIDs)

		status.Features[f.FeatureName] = &f

		// Update overall health
		if f.Enabled && f.HealthStatus == HealthStatusUnhealthy {
			status.OverallHealth = HealthStatusUnhealthy
		} else if f.Enabled && f.HealthStatus == HealthStatusDegraded && status.OverallHealth == HealthStatusHealthy {
			status.OverallHealth = HealthStatusDegraded
		}
	}

	return status, nil
}

// GetFeatureState returns the state of a specific feature
func (fm *FeatureManager) GetFeatureState(ctx context.Context, routeID string, feature FeatureName) (*ServiceFeature, error) {
	orgID, err := fm.routeOrg(ctx, routeID)
	if err != nil {
		return nil, err
	}
	return fm.getFeature(ctx, routeID, orgID, feature)
}

// UpdateFeatureHealth records the health verdict of a feature on a route.
//
// This is the only writer of service_features.health_status in the tree, and
// until v162 it had no caller at all — so the coloured dot beside each feature
// on the Zero Trust page and the badge on the route's feature panel could only
// ever read 'unknown'. Its caller is now the connection test, which already
// dials the upstream, resolves the Ziti service and validates the Guacamole
// connection: the verdict was being measured and thrown away.
func (fm *FeatureManager) UpdateFeatureHealth(ctx context.Context, routeID string, feature FeatureName, health HealthStatus, errorMsg string) error {
	orgID, err := fm.routeOrg(ctx, routeID)
	if err != nil {
		return err
	}
	_, err = fm.db.Pool.Exec(ctx, `
		UPDATE service_features
		SET health_status = $1,
		    last_health_check = NOW(),
		    error_message = CASE WHEN $2 = '' THEN NULL ELSE $2 END,
		    updated_at = NOW()
		WHERE route_id = $3 AND feature_name = $4 AND org_id = $5
	`, health, errorMsg, routeID, feature, orgID)
	return err
}

// Helper methods

func (fm *FeatureManager) getOrCreateFeature(ctx context.Context, routeID, orgID string, feature FeatureName) (*ServiceFeature, error) {
	f, err := fm.getFeature(ctx, routeID, orgID, feature)
	if err == nil {
		return f, nil
	}

	// Create new feature record
	id := uuid.New().String()
	_, err = fm.db.Pool.Exec(ctx, `
		INSERT INTO service_features (id, route_id, org_id, feature_name, enabled, config, resource_ids, status, health_status)
		VALUES ($1, $2, $3, $4, false, '{}', '{}', $5, $6)
	`, id, routeID, orgID, feature, FeatureStatusDisabled, HealthStatusUnknown)
	if err != nil {
		return nil, err
	}

	return &ServiceFeature{
		ID:           id,
		RouteID:      routeID,
		FeatureName:  feature,
		Enabled:      false,
		Status:       FeatureStatusDisabled,
		HealthStatus: HealthStatusUnknown,
	}, nil
}

func (fm *FeatureManager) getFeature(ctx context.Context, routeID, orgID string, feature FeatureName) (*ServiceFeature, error) {
	var f ServiceFeature
	var featureName string
	var configJSON, resourceJSON []byte
	var errorMsg, enabledBy *string
	var lastHealthCheck, enabledAt *time.Time
	var healthStatus, featureStatus string

	err := fm.db.Pool.QueryRow(ctx, `
		SELECT id, route_id, feature_name, COALESCE(enabled, false), config, resource_ids,
		       COALESCE(status, 'disabled'), error_message, last_health_check,
		       COALESCE(health_status, 'unknown'),
		       enabled_at, enabled_by, created_at, updated_at
		FROM service_features
		WHERE route_id = $1 AND feature_name = $2 AND org_id = $3
	`, routeID, feature, orgID).Scan(&f.ID, &f.RouteID, &featureName, &f.Enabled,
		&configJSON, &resourceJSON, &featureStatus, &errorMsg,
		&lastHealthCheck, &healthStatus, &enabledAt, &enabledBy,
		&f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		return nil, err
	}

	f.FeatureName = FeatureName(featureName)
	f.Status = FeatureStatus(featureStatus)
	f.HealthStatus = HealthStatus(healthStatus)
	if errorMsg != nil {
		f.ErrorMessage = *errorMsg
	}
	if lastHealthCheck != nil {
		f.LastHealthCheck = lastHealthCheck
	}
	if enabledAt != nil {
		f.EnabledAt = enabledAt
	}
	if enabledBy != nil {
		f.EnabledBy = *enabledBy
	}

	json.Unmarshal(configJSON, &f.Config)
	redactFeatureConfig(f.Config)
	json.Unmarshal(resourceJSON, &f.ResourceIDs)

	return &f, nil
}

func (fm *FeatureManager) updateFeatureStatus(ctx context.Context, featureID, orgID string, status FeatureStatus, errorMsg string) error {
	_, err := fm.db.Pool.Exec(ctx, `
		UPDATE service_features
		SET status = $1,
		    error_message = CASE WHEN $2 = '' THEN NULL ELSE $2 END,
		    updated_at = NOW()
		WHERE id = $3 AND org_id = $4
	`, status, errorMsg, featureID, orgID)
	return err
}

func (fm *FeatureManager) validateFeatureDependencies(ctx context.Context, routeID, orgID string, feature FeatureName) error {
	switch feature {
	case FeatureBrowZer:
		// BrowZer requires Ziti to be enabled
		zitiFeature, err := fm.getFeature(ctx, routeID, orgID, FeatureZiti)
		if err != nil || !zitiFeature.Enabled {
			return fmt.Errorf("BrowZer requires Ziti to be enabled first")
		}
	}
	return nil
}

func (fm *FeatureManager) validateRouteTypeCompatibility(ctx context.Context, routeID, orgID string, feature FeatureName) error {
	var routeType string
	err := fm.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(route_type, 'http') FROM proxy_routes WHERE id = $1 AND org_id = $2`,
		routeID, orgID).Scan(&routeType)
	if err != nil {
		return fmt.Errorf("route not found")
	}

	switch feature {
	case FeatureGuacamole:
		// Guacamole only works with SSH, RDP, VNC, or Telnet routes
		validTypes := map[string]bool{"ssh": true, "rdp": true, "vnc": true, "telnet": true}
		if !validTypes[routeType] {
			return fmt.Errorf("Guacamole only supports SSH, RDP, VNC, or Telnet route types")
		}
	}
	return nil
}

func (fm *FeatureManager) getDependentFeatures(ctx context.Context, routeID, orgID string, feature FeatureName) ([]FeatureName, error) {
	var dependents []FeatureName

	switch feature {
	case FeatureZiti:
		// BrowZer depends on Ziti
		browzerFeature, err := fm.getFeature(ctx, routeID, orgID, FeatureBrowZer)
		if err == nil && browzerFeature.Enabled {
			dependents = append(dependents, FeatureBrowZer)
		}
	}

	return dependents, nil
}

func (fm *FeatureManager) provisionFeature(ctx context.Context, routeID, orgID string, feature FeatureName, config *FeatureConfig) (map[string]string, error) {
	resourceIDs := make(map[string]string)

	switch feature {
	case FeatureZiti:
		// Get route details (the service name derives from the route name, so
		// this read happens in both the reconciler and imperative paths).
		var routeName, toURL string
		var remoteHost *string
		var remotePort *int
		err := fm.db.Pool.QueryRow(ctx,
			`SELECT name, to_url, remote_host, remote_port FROM proxy_routes WHERE id = $1 AND org_id = $2`,
			routeID, orgID).Scan(&routeName, &toURL, &remoteHost, &remotePort)
		if err != nil {
			return nil, fmt.Errorf("route not found: %w", err)
		}

		serviceName := config.ZitiServiceName
		if serviceName == "" {
			serviceName = fmt.Sprintf("openidx-%s", routeName)
		}
		// The reconciler adopts and converges whatever service this name
		// already names, so it must not be another organization's or the
		// install's (ziti_scope.go).
		claimed, err := zitiServiceNameClaimed(ctx, fm.db, orgID, serviceName)
		if err != nil {
			return nil, fmt.Errorf("check the ziti service name: %w", err)
		}
		if claimed {
			return nil, fmt.Errorf("a ziti service named %q already exists; choose another ziti_service_name", serviceName)
		}

		if fm.reconcilerEnabled.Load() {
			// The reconciler owns service/policy/hosting creation. Record only the
			// service name so syncRouteFlags writes proxy_routes.ziti_service_name —
			// loadDesiredRoutes keys on that — and the handler's enqueueReconcile
			// triggers convergence. Any imperative controller mutation here would
			// duplicate the reconciler and double-host the service (the psm 502).
			resourceIDs["ziti_service_name"] = serviceName
			return resourceIDs, nil
		}

		if fm.ziti() == nil || !fm.ziti().IsInitialized() {
			return nil, fmt.Errorf("Ziti manager not available")
		}

		// Determine host and port
		host := config.ZitiHost
		port := config.ZitiPort
		if host == "" && remoteHost != nil {
			host = *remoteHost
		}
		if port == 0 && remotePort != nil {
			port = *remotePort
		}

		// Create Ziti service
		zitiService, err := fm.ziti().CreateServiceWithConfig(ctx, serviceName, host, port)
		if err != nil {
			return nil, fmt.Errorf("failed to create Ziti service: %w", err)
		}

		resourceIDs["ziti_service_id"] = zitiService.ID
		resourceIDs["ziti_service_name"] = zitiService.Name

		// Create Bind policy so access-proxy can host this service
		bindPolicyID, err := fm.ziti().CreateServicePolicy(ctx,
			fmt.Sprintf("openidx-bind-%s", serviceName),
			"Bind",
			[]string{"#" + serviceName},
			[]string{"#access-proxy-clients"})
		if err != nil {
			fm.logger.Warn("Failed to create Bind policy", zap.Error(err))
		} else {
			// DO UPDATE, not DO NOTHING: a re-published app with different roles
			// must correct the mirror row, otherwise the local view of who can
			// reach the service stays frozen at whatever was written first.
			if _, mErr := upsertMirrorPolicy(ctx, fm.db, mirrorPolicyRow{
				ZitiID:        bindPolicyID,
				Name:          fmt.Sprintf("openidx-bind-%s", serviceName),
				PolicyType:    "Bind",
				ServiceRoles:  []string{"#" + serviceName},
				IdentityRoles: []string{"#access-proxy-clients"},
				OrgID:         orgID,
			}); mErr != nil {
				fm.logger.Warn("Failed to mirror Bind policy", zap.Error(mErr))
			}
		}

		// Create Dial policy so access-proxy can dial this service
		dialPolicyID, err := fm.ziti().CreateServicePolicy(ctx,
			fmt.Sprintf("openidx-dial-%s", serviceName),
			"Dial",
			[]string{"#" + serviceName},
			[]string{"#access-proxy-clients"})
		if err != nil {
			fm.logger.Warn("Failed to create Dial policy", zap.Error(err))
		} else {
			if _, mErr := upsertMirrorPolicy(ctx, fm.db, mirrorPolicyRow{
				ZitiID:        dialPolicyID,
				Name:          fmt.Sprintf("openidx-dial-%s", serviceName),
				PolicyType:    "Dial",
				ServiceRoles:  []string{"#" + serviceName},
				IdentityRoles: []string{"#access-proxy-clients"},
				OrgID:         orgID,
			}); mErr != nil {
				fm.logger.Warn("Failed to mirror Dial policy", zap.Error(mErr))
			}
		}

		// Create Service Edge Router Policy so the service is available on all edge routers
		serBody, _ := json.Marshal(map[string]interface{}{
			"name":            fmt.Sprintf("openidx-serp-%s", serviceName),
			"semantic":        "AnyOf",
			"serviceRoles":    []string{"#" + serviceName},
			"edgeRouterRoles": []string{"#all"},
		})
		_, serpStatus, serpErr := fm.ziti().mgmtRequest("POST", "/edge/management/v1/service-edge-router-policies", serBody)
		if serpErr != nil || (serpStatus != http.StatusCreated && serpStatus != http.StatusOK) {
			fm.logger.Warn("Failed to create service edge router policy", zap.Error(serpErr), zap.Int("status", serpStatus))
		}

		// Update proxy route with Ziti service name.
		//
		// The service, its policies and its edge-router policy already exist on
		// the controller. This row is the only thing that makes the route use
		// them: without it the route serves over plain HTTP while a fully
		// configured service sits on the overlay that nothing points at, and
		// the feature reports itself provisioned.
		if _, err := fm.db.Pool.Exec(ctx,
			"UPDATE proxy_routes SET ziti_enabled=true, ziti_service_name=$1, updated_at=NOW() WHERE id=$2 AND org_id=$3",
			serviceName, routeID, orgID); err != nil {
			return nil, fmt.Errorf("the ziti service %q was created on the controller but the route "+
				"could not be pointed at it; the route is still serving without the overlay: %w",
				serviceName, err)
		}

		// Host the service so it has a terminator. The controller has just
		// created the service; the access-proxy SDK may not have synced it
		// yet, so an immediate Listen fails with "service not found in ziti
		// network". Retry in the background (the handler returns 200 now) until
		// the SDK discovers it, mirroring the startup HostAllServices path.
		if zm := fm.ziti(); zm != nil {
			go func() {
				for attempt := 1; attempt <= 8; attempt++ {
					if _, e := zm.GetServiceByName(serviceName); e == nil {
						if he := zm.HostService(serviceName, host, port); he == nil {
							fm.logger.Info("Hosted Ziti service after discovery",
								zap.String("service", serviceName), zap.Int("attempt", attempt))
							return
						}
					}
					time.Sleep(2 * time.Second)
				}
				fm.logger.Warn("Failed to host Ziti service after retries (no terminator)",
					zap.String("service", serviceName))
			}()
		}

	case FeatureBrowZer:
		if fm.reconcilerEnabled.Load() {
			// BrowZer hosting (host.v1 / hop) is driven by the reconciler off the
			// proxy_routes.browzer_enabled + hosting_mode flags. The ziti_services
			// lookup + role-attr patch below would fail here anyway, since the
			// reconciler may not have created the service yet. Just mark it; the
			// handler's enqueueReconcile converges.
			resourceIDs["browzer_enabled"] = "true"
			return resourceIDs, nil
		}

		if fm.ziti() == nil || !fm.ziti().IsInitialized() {
			return nil, fmt.Errorf("Ziti manager not available")
		}

		// Get the Ziti service ID for this route so we can add the browzer-enabled role attribute
		var zitiServiceID string
		err := fm.db.Pool.QueryRow(ctx,
			`SELECT zs.ziti_id FROM ziti_services zs
			 JOIN proxy_routes pr ON pr.ziti_service_name = zs.name AND zs.org_id = pr.org_id
			 WHERE pr.id = $1 AND pr.org_id = $2`, routeID, orgID).Scan(&zitiServiceID)
		if err != nil {
			return nil, fmt.Errorf("no Ziti service found for route (enable Ziti first): %w", err)
		}

		// Add browzer-enabled role attribute to the Ziti service on the controller
		attrs, err := fm.ziti().GetServiceRoleAttributes(ctx, zitiServiceID)
		if err != nil {
			return nil, fmt.Errorf("failed to get service attributes: %w", err)
		}
		hasBrowzer := false
		for _, a := range attrs {
			if a == "browzer-enabled" {
				hasBrowzer = true
				break
			}
		}
		if !hasBrowzer {
			attrs = append(attrs, "browzer-enabled")
			if err := fm.ziti().PatchServiceRoleAttributes(ctx, zitiServiceID, attrs); err != nil {
				return nil, fmt.Errorf("failed to add browzer-enabled attribute: %w", err)
			}
		}

		resourceIDs["browzer_enabled"] = "true"
		resourceIDs["ziti_service_id"] = zitiServiceID

		// NOTE: BrowZer config regeneration is deliberately NOT done here.
		// queryBrowZerRoutes reads proxy_routes.browzer_enabled, which isn't
		// committed until syncRouteFlags runs later in EnableFeature — so
		// regenerating now (the old fire-and-forget goroutine did) races the
		// commit and can write empty configs. EnableFeature regenerates
		// synchronously after the flag is committed.

	case FeatureGuacamole:
		if fm.guacamoleClient == nil {
			return nil, fmt.Errorf("Guacamole client not available")
		}

		// Get route details
		var routeName string
		var remoteHost *string
		var remotePort *int
		err := fm.db.Pool.QueryRow(ctx,
			`SELECT name, remote_host, remote_port FROM proxy_routes WHERE id = $1 AND org_id = $2`,
			routeID, orgID).Scan(&routeName, &remoteHost, &remotePort)
		if err != nil {
			return nil, fmt.Errorf("route not found: %w", err)
		}

		// Determine connection details
		target := resolveGuacamoleTarget(config, remoteHost, remotePort)
		host, port, protocol := target.GuacamoleHost, target.GuacamolePort, target.GuacamoleProtocol

		// Create Guacamole connection
		connParams := map[string]string{}
		if config.GuacamoleUsername != "" {
			connParams["username"] = config.GuacamoleUsername
		}
		if config.GuacamolePassword != "" {
			connParams["password"] = config.GuacamolePassword
		}

		// The gateway connects to what it is given, so it is given a judged
		// address.
		dialHost, err := emitAddress(ctx, host, "")
		if err != nil {
			return nil, fmt.Errorf("target refused: %w", err)
		}
		connID, err := fm.guacamoleClient.CreateConnection(routeName, protocol, dialHost, port, connParams)
		if err != nil {
			return nil, fmt.Errorf("failed to create Guacamole connection: %w", err)
		}

		resourceIDs["guacamole_connection_id"] = connID
	}

	return resourceIDs, nil
}

func (fm *FeatureManager) deprovisionFeature(ctx context.Context, routeID string, feature FeatureName, resourceIDs map[string]string) error {
	switch feature {
	case FeatureZiti:
		if fm.reconcilerEnabled.Load() {
			// Reconciler owns teardown; clearing proxy_routes.ziti_enabled
			// (syncRouteFlags) drops the route from the desired set. Imperatively
			// deleting here would race a concurrent converge.
			return nil
		}
		if fm.ziti() != nil && fm.ziti().IsInitialized() {
			if serviceID, ok := resourceIDs["ziti_service_id"]; ok && serviceID != "" {
				if err := fm.ziti().DeleteService(ctx, serviceID); err != nil {
					fm.logger.Warn("Failed to delete Ziti service", zap.Error(err))
				}
			}
		}

	case FeatureBrowZer:
		if fm.reconcilerEnabled.Load() {
			// Reconciler owns the host.v1/hop hosting tied to browzer_enabled;
			// clearing the flag (syncRouteFlags) is the whole teardown.
			return nil
		}
		// Remove browzer-enabled role attribute from Ziti service
		if fm.ziti() != nil && fm.ziti().IsInitialized() {
			if zitiServiceID, ok := resourceIDs["ziti_service_id"]; ok && zitiServiceID != "" {
				attrs, err := fm.ziti().GetServiceRoleAttributes(ctx, zitiServiceID)
				if err == nil {
					filtered := make([]string, 0, len(attrs))
					for _, a := range attrs {
						if a != "browzer-enabled" {
							filtered = append(filtered, a)
						}
					}
					if err := fm.ziti().PatchServiceRoleAttributes(ctx, zitiServiceID, filtered); err != nil {
						fm.logger.Warn("Failed to remove browzer-enabled attribute", zap.Error(err))
					}
				}
			}
		}
		// NOTE: regeneration happens in DisableFeature after syncRouteFlags
		// commits browzer_enabled=false (see provisionFeature note above).

	case FeatureGuacamole:
		if fm.guacamoleClient != nil {
			if connID, ok := resourceIDs["guacamole_connection_id"]; ok && connID != "" {
				if err := fm.guacamoleClient.DeleteConnection(connID); err != nil {
					fm.logger.Warn("Failed to delete Guacamole connection", zap.Error(err))
				}
			}
		}
	}

	return nil
}

func (fm *FeatureManager) syncRouteFlags(ctx context.Context, routeID, orgID string, feature FeatureName, enabled bool, resourceIDs map[string]string) error {
	switch feature {
	case FeatureZiti:
		var serviceName *string
		if enabled && resourceIDs != nil {
			if name, ok := resourceIDs["ziti_service_name"]; ok {
				serviceName = &name
			}
		}
		_, err := fm.db.Pool.Exec(ctx,
			`UPDATE proxy_routes SET ziti_enabled = $1, ziti_service_name = $2, updated_at = NOW() WHERE id = $3 AND org_id = $4`,
			enabled, serviceName, routeID, orgID)
		return err

	case FeatureBrowZer:
		_, err := fm.db.Pool.Exec(ctx,
			`UPDATE proxy_routes SET browzer_enabled = $1, updated_at = NOW() WHERE id = $2 AND org_id = $3`,
			enabled, routeID, orgID)
		return err

	case FeatureGuacamole:
		var connID *string
		if enabled && resourceIDs != nil {
			if id, ok := resourceIDs["guacamole_connection_id"]; ok {
				connID = &id
			}
		}
		_, err := fm.db.Pool.Exec(ctx,
			`UPDATE proxy_routes SET guacamole_connection_id = $1, updated_at = NOW() WHERE id = $2 AND org_id = $3`,
			connID, routeID, orgID)
		return err
	}
	return nil
}

// resolveGuacamoleTarget is the connection an enable makes: the config's
// protocol, host, port and user, with the route's remote host and port and the
// ssh protocol for what it leaves out.
func resolveGuacamoleTarget(config *FeatureConfig, remoteHost *string, remotePort *int) FeatureConfig {
	var t FeatureConfig
	if config != nil {
		t = FeatureConfig{
			GuacamoleProtocol: config.GuacamoleProtocol,
			GuacamoleHost:     config.GuacamoleHost,
			GuacamolePort:     config.GuacamolePort,
			GuacamoleUsername: config.GuacamoleUsername,
		}
	}
	if t.GuacamoleHost == "" && remoteHost != nil {
		t.GuacamoleHost = *remoteHost
	}
	if t.GuacamolePort == 0 && remotePort != nil {
		t.GuacamolePort = *remotePort
	}
	if t.GuacamoleProtocol == "" {
		t.GuacamoleProtocol = "ssh"
	}
	return t
}

// prepareGuacamoleConfig resolves what a Guacamole enable connects to, and
// with which password.
//
// The target is resolved as provisioning always has, and stored that way, so
// a later enable can tell whether it names the same one.
//
// The password is never returned to a client (redactFeatureConfig), so an
// enable that leaves it out keeps the stored one, as a form that leaves the
// field blank means "unchanged" -- but only for the same protocol, host, port
// and user. A password belongs to the account it was entered for; carried to a
// target the caller chose, it would be handed to whoever answers there. A
// config stored before targets were recorded may not name a complete one, and
// then keeps no password.
func (fm *FeatureManager) prepareGuacamoleConfig(ctx context.Context, routeID, orgID, featureID string, req *FeatureConfig) (*FeatureConfig, error) {
	var remoteHost *string
	var remotePort *int
	if err := fm.db.Pool.QueryRow(ctx,
		`SELECT remote_host, remote_port FROM proxy_routes WHERE id = $1 AND org_id = $2`,
		routeID, orgID).Scan(&remoteHost, &remotePort); err != nil {
		return nil, fmt.Errorf("route not found: %w", err)
	}
	cfg := resolveGuacamoleTarget(req, remoteHost, remotePort)
	if req != nil && req.GuacamolePassword != "" {
		cfg.GuacamolePassword = req.GuacamolePassword
		return &cfg, nil
	}

	var raw []byte
	if err := fm.db.Pool.QueryRow(ctx,
		`SELECT COALESCE(config, '{}'::jsonb) FROM service_features WHERE id = $1 AND org_id = $2`,
		featureID, orgID).Scan(&raw); err != nil {
		return nil, fmt.Errorf("failed to read the feature's stored config: %w", err)
	}
	var stored FeatureConfig
	if json.Unmarshal(raw, &stored) != nil || stored.GuacamolePassword == "" {
		return &cfg, nil
	}
	sameTarget := stored.GuacamoleProtocol != "" && stored.GuacamoleHost != "" && stored.GuacamolePort != 0 &&
		stored.GuacamoleProtocol == cfg.GuacamoleProtocol && stored.GuacamoleHost == cfg.GuacamoleHost &&
		stored.GuacamolePort == cfg.GuacamolePort && stored.GuacamoleUsername == cfg.GuacamoleUsername
	if !sameTarget {
		return &cfg, nil
	}
	password, err := fm.openSecret(stored.GuacamolePassword)
	if err != nil {
		return nil, fmt.Errorf("the stored Guacamole password cannot be decrypted with this service's ENCRYPTION_KEY; send it again: %w", err)
	}
	cfg.GuacamolePassword = password
	return &cfg, nil
}

// storedConfigJSON is the form a feature's config is written in. The password
// is sealed with the access service's ENCRYPTION_KEY cipher; it used to be
// written in plaintext, readable by anything that could read the table or a
// backup of it. The sealed value is tagged, so cmd/rekey reaches it inside the
// JSON when a key is rotated out.
func (fm *FeatureManager) storedConfigJSON(config *FeatureConfig) ([]byte, error) {
	if config == nil {
		return json.Marshal(config)
	}
	stored := *config
	sealed, err := fm.sealSecret(stored.GuacamolePassword)
	if err != nil {
		return nil, err
	}
	stored.GuacamolePassword = sealed
	return json.Marshal(stored)
}

func (fm *FeatureManager) sealSecret(plaintext string) (string, error) {
	if plaintext == "" || fm.cipher == nil {
		return plaintext, nil
	}
	return fm.cipher.Encrypt(plaintext)
}

// openSecret reads a stored secret. One written before sealing was added is
// untagged and comes back as it is: it keeps working, and it is sealed at the
// next enable or by SealStoredSecrets. A sealed value the cipher cannot open is
// an error, not a password: sent to the broker, the ciphertext would be a
// wrong credential that nothing reports.
func (fm *FeatureManager) openSecret(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if fm.cipher == nil {
		if secretcrypt.IsEncrypted(stored) {
			return "", fmt.Errorf("the value is sealed and no cipher is configured")
		}
		return stored, nil
	}
	plaintext, err := fm.cipher.Decrypt(stored)
	if err != nil {
		return "", err
	}
	if secretcrypt.IsEncrypted(plaintext) {
		// A cipher without a key (no ENCRYPTION_KEY) hands a sealed value back.
		return "", fmt.Errorf("the value is sealed and the configured ENCRYPTION_KEY cannot open it")
	}
	return plaintext, nil
}

// redactFeatureConfig takes the secret out of a feature config before it is
// returned: the Guacamole password, sealed or, from before sealing, in
// plaintext. guacamole_password_set says whether one is stored.
func redactFeatureConfig(cfg map[string]interface{}) {
	password, ok := cfg[guacamolePasswordKey]
	if !ok {
		return
	}
	delete(cfg, guacamolePasswordKey)
	if s, _ := password.(string); s != "" {
		cfg[guacamolePasswordSetKey] = true
	}
}

// SealStoredSecrets seals the Guacamole passwords written in plaintext before
// sealing was added, so none of them waits for its feature's next enable.
// cmd/access-service runs it at startup, where the key is. Without a key
// (no ENCRYPTION_KEY) there is nothing to seal with, and it does nothing. A row
// is updated only while it still holds the plaintext that was read, so
// replicas starting together seal each row once. It returns how many it sealed.
func (fm *FeatureManager) SealStoredSecrets(ctx context.Context) (int, error) {
	if fm.cipher == nil {
		return 0, nil
	}
	if probe, err := fm.cipher.Encrypt("probe"); err != nil || !secretcrypt.IsEncrypted(probe) {
		return 0, nil
	}
	ctx = orgctx.WithBypassRLS(ctx)

	type legacy struct{ id, orgID, password string }
	var found []legacy
	//orgscope:ignore startup sweep over every organization's features; each row is then updated under its own org_id
	rows, err := fm.db.Pool.Query(ctx, `
		SELECT id::text, org_id::text, config ->> 'guacamole_password'
		  FROM service_features
		 WHERE COALESCE(config ->> 'guacamole_password', '') <> ''
		   AND config ->> 'guacamole_password' NOT LIKE 'encv1:%'
		   AND config ->> 'guacamole_password' NOT LIKE 'encv2:%'`)
	if err != nil {
		return 0, fmt.Errorf("failed to find plaintext feature secrets: %w", err)
	}
	for rows.Next() {
		var l legacy
		if err := rows.Scan(&l.id, &l.orgID, &l.password); err != nil {
			rows.Close()
			return 0, fmt.Errorf("failed to read a plaintext feature secret: %w", err)
		}
		found = append(found, l)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("failed to read the plaintext feature secrets: %w", err)
	}

	sealed := 0
	for _, l := range found {
		value, err := fm.cipher.Encrypt(l.password)
		if err != nil {
			return sealed, fmt.Errorf("failed to seal a feature secret: %w", err)
		}
		tag, err := fm.db.Pool.Exec(ctx, `
			UPDATE service_features
			   SET config = jsonb_set(config, '{guacamole_password}', to_jsonb($1::text))
			 WHERE id = $2 AND org_id = $3 AND config ->> 'guacamole_password' = $4`,
			value, l.id, l.orgID, l.password)
		if err != nil {
			return sealed, fmt.Errorf("failed to store a sealed feature secret: %w", err)
		}
		sealed += int(tag.RowsAffected())
	}
	return sealed, nil
}
