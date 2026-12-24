package access

// Deleting a published application unpublishes it. The routes a publish made
// for it (proxy_routes.published_app_id) go with it, each with the application
// that decides it, its assignments and its overlay, as a consolidation removes
// a superseded route. A route no publish made is left alone.

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// unpublishedRoute is one route a delete removed.
type unpublishedRoute struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	FromURL     string `json:"from_url"`
	zitiService string
}

func (s *Service) handleDeleteApp(c *gin.Context) {
	appID := c.Param("appId")
	ctx := c.Request.Context()
	org, err := orgctx.From(ctx)
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}

	routes, err := s.unpublishApp(ctx, org.ID, appID)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"error": "app not found"})
		return
	}
	if err != nil {
		s.logger.Error("delete published app", logsafe.String("app_id", appID), zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "the application could not be deleted; try again"})
		return
	}

	ids := make([]string, 0, len(routes))
	message := "app deleted"
	for _, r := range routes {
		ids = append(ids, r.ID)
		message += fmt.Sprintf("; removed route %q (%s) with its application and assignments", r.Name, r.FromURL)
	}
	s.logAuditEvent(c, "app_deleted", appID, "published_app", map[string]interface{}{"removed_route_ids": ids})
	c.JSON(http.StatusOK, gin.H{"message": message, "removed_routes": routes})
}

// appRoutes reads the routes a publish made for the application. The
// application must be the organization's: pgx.ErrNoRows otherwise.
func (s *Service) appRoutes(ctx context.Context, orgID, appID string) ([]unpublishedRoute, error) {
	var found string
	if err := s.db.Pool.QueryRow(ctx, `SELECT id::text FROM published_apps WHERE id::text = $1 AND org_id = $2`,
		appID, orgID).Scan(&found); err != nil {
		return nil, err
	}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id::text, name, from_url, COALESCE(ziti_service_name, '')
		  FROM proxy_routes WHERE published_app_id = $1 AND org_id = $2 ORDER BY created_at, id`, found, orgID)
	if err != nil {
		return nil, fmt.Errorf("read the application's routes: %w", err)
	}
	defer rows.Close()
	routes := []unpublishedRoute{}
	for rows.Next() {
		var r unpublishedRoute
		if err := rows.Scan(&r.ID, &r.Name, &r.FromURL, &r.zitiService); err != nil {
			return nil, fmt.Errorf("read the application's routes: %w", err)
		}
		routes = append(routes, r)
	}
	return routes, rows.Err()
}

// unpublishApp removes the published application and its routes, and returns
// the routes it removed.
func (s *Service) unpublishApp(ctx context.Context, orgID, appID string) ([]unpublishedRoute, error) {
	routes, err := s.appRoutes(ctx, orgID, appID)
	if err != nil {
		return nil, err
	}

	// What needs the route rows goes first: the overlay is found by route id.
	zm := s.ziti()
	for _, r := range routes {
		s.deprovisionGuacamoleForRoute(ctx, r.ID)
		if zm != nil {
			if err := zm.TeardownZitiForRoute(ctx, r.ID); err != nil {
				s.logger.Warn("unpublish: ziti teardown failed", zap.String("route_id", r.ID), zap.Error(err))
			}
		}
	}

	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin the unpublish: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	// A publish of this application takes the same lock.
	var locked string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM published_apps WHERE id = $1 AND org_id = $2 FOR UPDATE`,
		appID, orgID).Scan(&locked); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM proxy_routes WHERE published_app_id = $1 AND org_id = $2 FOR UPDATE`,
		appID, orgID)
	if err != nil {
		return nil, fmt.Errorf("lock the application's routes: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("lock the application's routes: %w", err)
	}
	if err := deleteRouteAssignments(ctx, tx, orgID, ids); err != nil {
		return nil, err
	}
	// The application of a route goes with it (ON DELETE CASCADE); the tile is
	// also removed by its client id, for one that was never linked.
	if _, err := tx.Exec(ctx, `DELETE FROM proxy_routes WHERE id::text = ANY($1) AND org_id = $2`, ids, orgID); err != nil {
		return nil, fmt.Errorf("remove the application's routes: %w", err)
	}
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `DELETE FROM applications WHERE client_id = $1 AND org_id = $2`,
			appTileClientID(id), orgID); err != nil {
			return nil, fmt.Errorf("remove the application of route %s: %w", id, err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM published_apps WHERE id = $1 AND org_id = $2`, appID, orgID); err != nil {
		return nil, fmt.Errorf("delete the published application: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit the unpublish: %w", err)
	}
	if len(routes) == 0 {
		return routes, nil
	}

	s.discardUnusedZitiServices(ctx, orgID, routes)
	// The BrowZer edge, the overlay and the application hosts follow the rows.
	s.refreshBrowZerEdge(ctx)
	s.reconcileApplicationHosts(ctx)
	return routes, nil
}

// deleteRouteAssignments removes who is assigned to the applications of the
// routes. The assignment tables have no foreign key to applications, so deleting
// an application leaves its rows: this runs before the applications go.
func deleteRouteAssignments(ctx context.Context, tx pgx.Tx, orgID string, routeIDs []string) error {
	tiles := make([]string, len(routeIDs))
	for i, id := range routeIDs {
		tiles[i] = appTileClientID(id)
	}
	for _, q := range []string{
		`DELETE FROM user_application_assignments WHERE org_id = $1 AND application_id IN
			(SELECT id FROM applications WHERE org_id = $1 AND (route_id::text = ANY($2) OR client_id = ANY($3)))`,
		`DELETE FROM group_application_assignments WHERE org_id = $1 AND application_id IN
			(SELECT id FROM applications WHERE org_id = $1 AND (route_id::text = ANY($2) OR client_id = ANY($3)))`,
	} {
		if _, err := tx.Exec(ctx, q, orgID, routeIDs, tiles); err != nil {
			return fmt.Errorf("remove the application's assignments: %w", err)
		}
	}
	return nil
}

// discardUnusedZitiServices removes by name what the teardown by route id does
// not find: a service recorded with no route id. A name another route or
// another organization still uses is left.
func (s *Service) discardUnusedZitiServices(ctx context.Context, orgID string, routes []unpublishedRoute) {
	zm := s.ziti()
	if zm == nil {
		return
	}
	for _, r := range routes {
		if r.zitiService == "" {
			continue
		}
		var used bool
		if err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx),
			//orgscope:ignore a Ziti service name is unique in the installation; a route or service of any organization keeps it
			`SELECT EXISTS (SELECT 1 FROM proxy_routes WHERE ziti_service_name = $1)
			     OR EXISTS (SELECT 1 FROM ziti_services WHERE name = $1 AND org_id IS DISTINCT FROM $2)`,
			r.zitiService, orgID).Scan(&used); err != nil || used {
			if err != nil {
				s.logger.Warn("unpublish: could not tell whether the ziti service is still used",
					logsafe.String("service", r.zitiService), zap.Error(err))
			}
			continue
		}
		if err := zm.DiscardZitiServiceNamed(ctx, orgID, r.zitiService); err != nil {
			s.logger.Warn("unpublish: ziti teardown by name failed", logsafe.String("service", r.zitiService), zap.Error(err))
		}
	}
}
