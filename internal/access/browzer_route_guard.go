package access

// Enabling BrowZer on a service replaces that service's BrowZer routes: it
// deletes them and inserts bare ones. A route that is a published
// application's, or that carries something an operator set, is not replaced:
// deleting it takes its application and assignments with it, and the new route
// has neither.

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
)

// browzerKeptRoute is a route an enable request would delete and may not.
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

// respondBrowZerRouteKept answers 409 naming the route that stays.
func respondBrowZerRouteKept(c *gin.Context, kept *browzerKeptRoute, note string) {
	c.JSON(http.StatusConflict, gin.H{
		"error": fmt.Sprintf("BrowZer was not enabled on the service: it would delete route %q (%s), which is a "+
			"published application's or carries assignments or restrictions. Change that route through publishing.",
			kept.Name, kept.FromURL) + note,
		"route_id":   kept.ID,
		"route_name": kept.Name,
	})
}
