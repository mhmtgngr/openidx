package access

// The overlay steps of the publish paths. A step that fails is an error the
// caller reads, and it leaves nothing half-made.

import (
	"context"
	"fmt"
	"net/http"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
)

// publishAddress is the host and port the overlay is given for a target. A
// target that names no host is refused.
func publishAddress(targetURL string) (string, int, error) {
	host, port := parseHostPort(targetURL)
	if host == "" {
		return "", 0, &publishRefusedError{status: http.StatusBadRequest,
			msg: "target_url: the application's target is not an address that can be connected"}
	}
	return host, port, nil
}

// enableAppOverlay enables the features asked for on the app's route, Ziti
// first. The error names the step that failed; the controller's own words are
// for the log.
func (s *Service) enableAppOverlay(ctx context.Context, routeID, appName, targetURL string, ziti, browzer bool, userID string) (string, error) {
	if ziti {
		host, port, err := publishAddress(targetURL)
		if err != nil {
			return "Ziti", err
		}
		cfg := &FeatureConfig{ZitiServiceName: "openidx-" + sanitizeName(appName), ZitiHost: host, ZitiPort: port}
		if err := s.featureManager.EnableFeature(ctx, routeID, FeatureZiti, cfg, userID); err != nil {
			s.logger.Warn("publish: enabling Ziti failed", logsafe.String("route_id", routeID), zap.Error(err))
			return "Ziti", err
		}
	}
	if browzer {
		if err := s.featureManager.EnableFeature(ctx, routeID, FeatureBrowZer, &FeatureConfig{}, userID); err != nil {
			s.logger.Warn("publish: enabling BrowZer failed", logsafe.String("route_id", routeID), zap.Error(err))
			return "BrowZer", err
		}
	}
	return "", nil
}

// restoreOverlay puts a consolidation's kept route back to the overlay flags it
// had, after a step failed: whatever this run turned on is taken down, and the
// flags say again what the app had, so consolidating once more restores it.
func (s *Service) restoreOverlay(ctx context.Context, orgID string, keep *consolidationRoute, keptOverlay bool) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), quickCreateRollbackTimeout)
	defer cancel()
	if !keptOverlay {
		if zm := s.ziti(); zm != nil {
			if err := zm.TeardownZitiForRoute(ctx, keep.id); err != nil {
				s.logger.Warn("consolidate: ziti teardown after a failed step", logsafe.String("route_id", keep.id), zap.Error(err))
			}
		}
		if _, err := s.db.Pool.Exec(ctx,
			`DELETE FROM service_features WHERE route_id=$1 AND org_id=$2 AND feature_name IN ('ziti','browzer')`,
			keep.id, orgID); err != nil {
			return fmt.Errorf("remove the features of the kept route: %w", err)
		}
	} else if _, err := s.db.Pool.Exec(ctx,
		`DELETE FROM service_features WHERE route_id=$1 AND org_id=$2 AND feature_name = 'browzer'`,
		keep.id, orgID); err != nil {
		return fmt.Errorf("remove the BrowZer feature of the kept route: %w", err)
	}
	if _, err := s.db.Pool.Exec(ctx, `
		UPDATE proxy_routes SET ziti_enabled=$3, browzer_enabled=$4, ziti_service_name=NULLIF($5,'')
		 WHERE id=$1 AND org_id=$2`, keep.id, orgID, keep.ziti, keep.browzer, keep.zitiService); err != nil {
		return fmt.Errorf("restore the overlay flags of the kept route: %w", err)
	}
	return nil
}
