package access

// Enabling BrowZer on a service replaces that service's BrowZer routes: it
// deletes them and inserts bare ones. Disabling it, and deleting the Ziti
// service, delete them too. A route that is a published application's, or that
// carries something an operator set, is not deleted: its application goes with
// it, and with that who is assigned.

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
)

// browzerKeptRoute is a route a request would delete and may not.
type browzerKeptRoute struct {
	ID, Name, FromURL string
}

// routeQuerier is the pool or a transaction.
type routeQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// keptBrowZerRoute returns the first route the writes would delete that must be
// kept, or nil when every one of them is plain. lock holds the routes the
// writes would delete for the rest of q's transaction, so that a publish cannot
// turn one into an application's between this look and the delete.
func keptBrowZerRoute(ctx context.Context, q routeQuerier, orgID string, writes []browzerRouteWrite, lock bool) (*browzerKeptRoute, error) {
	for _, w := range writes {
		if lock {
			var n int
			if err := q.QueryRow(ctx, `SELECT COUNT(*) FROM (SELECT r.id FROM proxy_routes r
				WHERE r.org_id = $1 AND r.browzer_enabled = true AND `+w.matches+` FOR UPDATE) held`,
				orgID, w.deleteKey).Scan(&n); err != nil {
				return nil, fmt.Errorf("lock the routes to be replaced: %w", err)
			}
		}
		var kept browzerKeptRoute
		err := q.QueryRow(ctx, `
			SELECT r.id::text, r.name, r.from_url
			  FROM proxy_routes r
			 WHERE r.org_id = $1 AND r.browzer_enabled = true AND `+w.matches+`
			   AND (COALESCE(r.requires_application, false)
			        OR r.published_app_id IS NOT NULL
			        OR EXISTS (SELECT 1 FROM applications a JOIN user_application_assignments u ON u.application_id = a.id
			                    WHERE a.route_id = r.id AND a.org_id = $1 AND u.org_id = $1)
			        OR EXISTS (SELECT 1 FROM applications a JOIN group_application_assignments g ON g.application_id = a.id
			                    WHERE a.route_id = r.id AND a.org_id = $1 AND g.org_id = $1)
			        OR `+routeRestrictedSQL+`)
			 ORDER BY r.created_at, r.id LIMIT 1`, orgID, w.deleteKey).Scan(&kept.ID, &kept.Name, &kept.FromURL)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return nil, fmt.Errorf("read the routes to be replaced: %w", err)
		default:
			return &kept, nil
		}
	}
	return nil, nil
}

// serviceBrowZerRoutes is every BrowZer route of a service, as the disable and
// delete actions remove them.
func serviceBrowZerRoutes(serviceName string) []browzerRouteWrite {
	return []browzerRouteWrite{{matches: `r.ziti_service_name = $2`, deleteKey: serviceName}}
}

// deleteServiceBrowZerRoutes removes the service's BrowZer routes, or none of
// them when one must be kept, which it returns.
func (s *Service) deleteServiceBrowZerRoutes(ctx context.Context, orgID, serviceName string) (*browzerKeptRoute, error) {
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	kept, err := keptBrowZerRoute(ctx, tx, orgID, serviceBrowZerRoutes(serviceName), true)
	if err != nil || kept != nil {
		return kept, err
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM proxy_routes WHERE ziti_service_name = $1 AND browzer_enabled = true AND org_id = $2`,
		serviceName, orgID); err != nil {
		return nil, fmt.Errorf("delete the routes: %w", err)
	}
	return nil, tx.Commit(ctx)
}

// respondBrowZerRouteKept answers 409 naming the route that stays. refused says
// what was not done.
func respondBrowZerRouteKept(c *gin.Context, kept *browzerKeptRoute, refused, note string) {
	c.JSON(http.StatusConflict, gin.H{
		"error": fmt.Sprintf("%s: it would delete route %q (%s), which is a "+
			"published application's or carries assignments or restrictions. Change that route through publishing.",
			refused, kept.Name, kept.FromURL) + note,
		"route_id":   kept.ID,
		"route_name": kept.Name,
	})
}
