package access

// The write behind the three publish paths (publish-app, publish and
// consolidate).
//
// An application has one host route, remembered on the route
// (proxy_routes.published_app_id, migration 276). Publishing it again updates
// that route and its application in place, so their ids, the assignments and
// everything an operator set on the route stay; on a new host the same route
// moves there. A host served by anything else is refused. No publish deletes a
// route it did not supersede in a consolidation, and a consolidation refuses
// when deleting one would lose assignments or restrictions.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// hostPublish is what one publish request carries.
type hostPublish struct {
	orgID, appID     string // the published application (published_apps.id)
	appName, appDesc string
	fromURL          string // a bare host, https://<host>
	targetURL        string
	tileURL          string // the link the launcher tile opens
	// preserveHost is nil when the request does not say: the route keeps its
	// setting, and a new route preserves the Host header.
	preserveHost *bool
	// keepRouteID is the route a consolidation keeps, and requireSignIn makes
	// that route ask for sign-in (consolidationRequiresSignIn).
	keepRouteID   string
	requireSignIn bool
}

// publishedRoute is what a publish did.
type publishedRoute struct {
	ID      string
	Created bool // false: the application's route was updated in place
}

// bareRoutePattern matches a from_url that names a host and no path.
const bareRoutePattern = `^https?://[^/]+/?$`

// publishRefusedError is a publish that does not go on, with the answer it
// gets: 409 when status is zero, because going on would lose or confuse
// something an operator set.
type publishRefusedError struct {
	status int
	msg    string
	code   string // the answer's "code", when it has one
}

func (e *publishRefusedError) Error() string { return e.msg }

// ensureHostRoute makes or updates the single host-level proxy route of a
// published application, and the application that decides it, in one
// transaction. Returns the route.
//
// A host is served by one enabled route in the whole installation (migration
// v211). Any enabled route on the host other than the application's own,
// another organization's or this one's, refuses the publish with a
// *routeHostTakenError before anything changes.
func (s *Service) ensureHostRoute(ctx context.Context, p hostPublish) (publishedRoute, error) {
	// An app registered before targets were judged at save is judged here.
	pin, err := judgePublishTarget(ctx, p.targetURL)
	if err != nil {
		return publishedRoute{}, err
	}
	res, err := s.writePublishedRoute(ctx, p, pin)
	switch {
	case isRouteHostTaken(err):
		return publishedRoute{}, s.routeHostTaken(ctx, p.fromURL)
	case err != nil:
		return publishedRoute{}, err
	}
	s.reconcileApplicationHosts(ctx)
	if !res.Created {
		// The route may have a new host or target: the overlay and the
		// BrowZer edge follow it, as after an edit of the route.
		s.refreshBrowZerEdge(ctx)
	}
	return res, nil
}

// writePublishedRoute is the transaction behind ensureHostRoute. It rolls back
// on any error, so what served the host before still does.
func (s *Service) writePublishedRoute(ctx context.Context, p hostPublish, targetPin string) (publishedRoute, error) {
	none := publishedRoute{}
	tx, err := s.db.Pool.Begin(ctx)
	if err != nil {
		return none, fmt.Errorf("begin the publish of %s: %w", p.fromURL, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Two publishes of one application take turns, so it never gets two routes.
	var locked string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM published_apps WHERE id = $1 AND org_id = $2 FOR UPDATE`,
		p.appID, p.orgID).Scan(&locked); err != nil {
		return none, fmt.Errorf("lock the published app: %w", err)
	}

	routeID := p.keepRouteID
	if routeID == "" {
		if routeID, err = ownHostRoute(ctx, tx, p); err != nil {
			return none, err
		}
	}
	holder, err := s.enabledRouteOnHost(ctx, p.fromURL)
	if err != nil {
		return none, fmt.Errorf("check who serves %s: %w", p.fromURL, err)
	}
	if holder != nil && (holder.OrgID != p.orgID || holder.ID != routeID) {
		return none, &routeHostTakenError{Holder: holder}
	}

	res := publishedRoute{ID: routeID, Created: routeID == ""}
	toURL := strings.TrimSuffix(p.targetURL, "/")
	if res.Created {
		res.ID = uuid.New().String()
		preserve := p.preserveHost == nil || *p.preserveHost
		if _, err := tx.Exec(ctx, `
			INSERT INTO proxy_routes (id, name, description, from_url, to_url,
				preserve_host, require_auth, allowed_roles, enabled, priority, route_type,
				inline_policy, require_device_trust, max_risk_score,
				allowed_groups, policy_ids, cors_allowed_origins, custom_headers,
				posture_check_ids, allowed_countries, idle_timeout, absolute_timeout, org_id,
				requires_application, target_pin, published_app_id)
			VALUES ($1, $2, $3, $4, $5, $6, true, '[]', true, 50, 'http',
				'', false, 100,
				'[]', '[]', '[]', '{}', '[]', '[]', 900, 43200, $7, true, $8, $9)`,
			res.ID, p.appName, fmt.Sprintf("Published app %q", p.appName),
			p.fromURL, toURL, preserve, p.orgID, targetPin, p.appID); err != nil {
			return none, err
		}
	} else {
		// Only what the publish carries. Every other column is the operator's.
		tag, err := tx.Exec(ctx, `
			UPDATE proxy_routes SET name = $3, from_url = $4, to_url = $5, target_pin = $6,
				preserve_host = COALESCE($7::boolean, preserve_host),
				requires_application = true, published_app_id = $8,
				require_auth = require_auth OR $9::boolean, updated_at = NOW()
			 WHERE id = $1 AND org_id = $2`,
			res.ID, p.orgID, p.appName, p.fromURL, toURL, targetPin, p.preserveHost, p.appID, p.requireSignIn)
		if err != nil {
			return none, fmt.Errorf("update the route of %s: %w", p.fromURL, err)
		}
		if tag.RowsAffected() != 1 {
			return none, fmt.Errorf("the route of %s is gone", p.fromURL)
		}
	}
	if err := writeRouteApplication(ctx, tx, p, res.ID); err != nil {
		return none, fmt.Errorf("write the application of %s: %w", p.fromURL, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return none, fmt.Errorf("commit the publish of %s: %w", p.fromURL, err)
	}
	return res, nil
}

// ownHostRoute is the application's host route: the one already on the host,
// else its only one (which the publish moves there), else "" (first publish).
// Path routes of the legacy per-path publish are consolidation's to merge.
func ownHostRoute(ctx context.Context, tx pgx.Tx, p hostPublish) (string, error) {
	rows, err := tx.Query(ctx, `
		SELECT id::text, COALESCE(host = proxy_route_host($3), false) AS on_host
		  FROM proxy_routes
		 WHERE org_id = $1 AND published_app_id = $2 AND from_url ~* $4
		 ORDER BY on_host DESC, enabled DESC, updated_at DESC`,
		p.orgID, p.appID, p.fromURL, bareRoutePattern)
	if err != nil {
		return "", fmt.Errorf("find the application's route: %w", err)
	}
	defer rows.Close()
	var ids []string
	var firstOnHost bool
	for rows.Next() {
		var id string
		var onHost bool
		if err := rows.Scan(&id, &onHost); err != nil {
			return "", fmt.Errorf("find the application's route: %w", err)
		}
		if len(ids) == 0 {
			firstOnHost = onHost
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("find the application's route: %w", err)
	}
	switch {
	case len(ids) == 0:
		return "", nil
	case firstOnHost || len(ids) == 1:
		return ids[0], nil
	}
	return "", &publishRefusedError{msg: fmt.Sprintf(
		"this application has %d routes on other hosts; remove the ones it should no longer use, then publish again", len(ids))}
}

// writeRouteApplication creates the application that decides the route, or
// updates what the publish carries on the one it has. Nobody is assigned by
// either: an administrator assigns people or groups.
func writeRouteApplication(ctx context.Context, tx pgx.Tx, p hostPublish, routeID string) error {
	tag, err := tx.Exec(ctx, `
		UPDATE applications SET name = $3, description = $4, base_url = $5, route_id = $6, updated_at = NOW()
		 WHERE client_id = $1 AND org_id = $2`,
		appTileClientID(routeID), p.orgID, p.appName, p.appDesc, p.tileURL, routeID)
	if err != nil || tag.RowsAffected() > 0 {
		return err
	}
	var linked bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM applications WHERE route_id = $1 AND org_id = $2)`,
		routeID, p.orgID).Scan(&linked); err != nil || linked {
		return err
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO applications (id, client_id, name, description, type, protocol, base_url, redirect_uris, enabled, route_id, org_id)
		VALUES ($1, $2, $3, $4, 'proxy', 'proxy', $5, '{}', true, $6, $7)`,
		uuid.New().String(), appTileClientID(routeID), p.appName, p.appDesc, p.tileURL, routeID, p.orgID)
	return err
}

// answerPublishRefused answers when err is a publish that does not go on, and
// reports whether it did.
func answerPublishRefused(c *gin.Context, err error) bool {
	var refused *publishRefusedError
	if !errors.As(err, &refused) {
		return false
	}
	status := refused.status
	if status == 0 {
		status = http.StatusConflict
	}
	body := gin.H{"error": refused.msg}
	if refused.code != "" {
		body["code"] = refused.code
	}
	c.JSON(status, body)
	return true
}

// publishMessage says what a publish did and who can open the application.
func (s *Service) publishMessage(ctx context.Context, orgID string, route publishedRoute) string {
	const open = " Assignment is not enforced on this install: every signed-in user of the organization can open it."
	enforced := s.config != nil && s.config.AccessAssignmentEnforce
	if route.Created {
		if !enforced {
			return "App published." + open
		}
		return "App published. Nobody is assigned yet: assign people or groups before anyone can open it."
	}
	msg := "App updated: the route and its settings were kept"
	var people, groups int
	err := s.db.Pool.QueryRow(ctx, `
		SELECT
		  (SELECT COUNT(*) FROM user_application_assignments u
		    WHERE u.application_id = a.id AND u.org_id = a.org_id AND (u.expires_at IS NULL OR u.expires_at > NOW())),
		  (SELECT COUNT(*) FROM group_application_assignments g WHERE g.application_id = a.id AND g.org_id = a.org_id)
		  FROM applications a WHERE a.route_id = $1 AND a.org_id = $2 LIMIT 1`,
		route.ID, orgID).Scan(&people, &groups)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		msg += "."
	case err != nil:
		s.logger.Warn("publish: could not count the assignments")
		msg += ". Its assignments were kept; they could not be counted."
	case people+groups == 0 && enforced:
		msg += ". Nobody is assigned yet: assign people or groups before anyone can open it."
	case people+groups == 0:
		msg += "."
	default:
		msg += ", and " + assignedCount(people, groups) + " assigned."
	}
	if !enforced {
		msg += open
	}
	return msg
}

// assignedCount is "1 person and 2 groups remain".
func assignedCount(people, groups int) string {
	n := func(n int, one, many string) string {
		if n == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", n, many)
	}
	switch {
	case groups == 0 && people == 1:
		return "1 person remains"
	case groups == 0:
		return n(people, "person", "people") + " remain"
	case people == 0 && groups == 1:
		return "1 group remains"
	case people == 0:
		return n(groups, "group", "groups") + " remain"
	}
	return n(people, "person", "people") + " and " + n(groups, "group", "groups") + " remain"
}
