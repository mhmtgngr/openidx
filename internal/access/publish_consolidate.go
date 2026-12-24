package access

// Which routes a consolidation merges, and which of them it keeps.

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// consolidationRoute is one route of an application being consolidated.
type consolidationRoute struct {
	id, name, fromURL string
	owner             string // published_app_id
	linked            bool   // a discovered path of this application points at it
	enabled, onHost   bool
	ziti, browzer     bool
	zitiService       string
	requireAuth       bool
	pathRoute         bool // from_url names a path, not the bare host
	// restricted: the route or its application carries a restriction that is
	// not the default. restrictions is all of them, for comparing two routes.
	restricted   bool
	restrictions string
	assigned     []string
}

// consolidationRequiresSignIn reports whether the kept route has to ask for
// sign-in: it now serves the whole host, so a public path route, or merging with
// a route that asked, must not leave the application open. A host route that was
// public and stands for no protected one keeps the operator's setting.
func consolidationRequiresSignIn(own []*consolidationRoute, keep *consolidationRoute) bool {
	if keep.pathRoute {
		return true
	}
	for _, r := range own {
		if r.requireAuth {
			return true
		}
	}
	return false
}

func (r *consolidationRoute) carries() bool { return r.restricted || len(r.assigned) > 0 }

// lostIfDeleted reports whether deleting r, keeping keep, would drop an
// assignment or a restriction.
func (r *consolidationRoute) lostIfDeleted(keep *consolidationRoute) bool {
	if r.restricted && r.restrictions != keep.restrictions {
		return true
	}
	held := map[string]bool{}
	for _, a := range keep.assigned {
		held[a] = true
	}
	for _, a := range r.assigned {
		if !held[a] {
			return true
		}
	}
	return false
}

// routeRestrictedSQL is true when the proxy route r, or an application linked
// to it in organization $1, carries a restriction that is not the default.
const routeRestrictedSQL = `(COALESCE(r.allowed_roles, '[]'::jsonb) NOT IN ('[]'::jsonb, 'null'::jsonb)
  OR COALESCE(r.allowed_groups, '[]'::jsonb) NOT IN ('[]'::jsonb, 'null'::jsonb)
  OR COALESCE(r.policy_ids, '[]'::jsonb) NOT IN ('[]'::jsonb, 'null'::jsonb)
  OR COALESCE(r.posture_check_ids, '[]'::jsonb) NOT IN ('[]'::jsonb, 'null'::jsonb)
  OR COALESCE(r.allowed_countries, '[]'::jsonb) NOT IN ('[]'::jsonb, 'null'::jsonb)
  OR COALESCE(r.inline_policy, '') <> ''
  OR COALESCE(r.require_device_trust, false)
  OR COALESCE(r.require_justification, false)
  OR COALESCE(r.max_risk_score, 100) < 100
  OR COALESCE(r.idle_timeout, 900) NOT IN (0, 900)
  OR COALESCE(r.absolute_timeout, 43200) NOT IN (0, 43200)
  OR EXISTS (SELECT 1 FROM applications a JOIN resource_conditions c ON c.application_id = a.id
              CROSS JOIN LATERAL jsonb_each(to_jsonb(c) - 'application_id' - 'org_id' - 'updated_at' - 'updated_by') cond
              WHERE a.route_id = r.id AND a.org_id = $1
                AND cond.value NOT IN ('null'::jsonb, 'false'::jsonb, '[]'::jsonb)))`

// consolidationRoutes returns the application's routes and the one to keep
// (nil: it has none). It changes nothing, and refuses when the host is served
// by a route that is not the application's, or when merging would lose an
// assignment or a restriction.
//
// The application's routes are those published for it and those its discovered
// paths point at. Any other route on the host, hand-made or another
// application's, is left as it is.
func (s *Service) consolidationRoutes(ctx context.Context, orgID, appID, fromURL string) ([]*consolidationRoute, *consolidationRoute, error) {
	rows, err := s.db.Pool.Query(ctx, `
		SELECT r.id::text, r.name, r.from_url, COALESCE(r.published_app_id::text, ''),
		       EXISTS (SELECT 1 FROM discovered_paths d WHERE d.route_id = r.id AND d.app_id = $2 AND d.org_id = $1),
		       COALESCE(r.enabled, false), COALESCE(r.host = proxy_route_host($3), false),
		       COALESCE(r.ziti_enabled, false), COALESCE(r.browzer_enabled, false), COALESCE(r.ziti_service_name, ''),
		       COALESCE(r.require_auth, true), COALESCE(r.from_url !~* $4, true),
		       `+routeRestrictedSQL+`,
		       jsonb_build_array(r.require_auth, r.allowed_roles, r.allowed_groups, r.policy_ids, r.posture_check_ids,
		           r.allowed_countries, r.inline_policy, r.require_device_trust, r.max_risk_score,
		           r.idle_timeout, r.absolute_timeout, COALESCE(r.require_justification, false),
		           CASE WHEN r.require_justification THEN r.justification_ttl_minutes END,
		           (SELECT jsonb_agg(to_jsonb(c) - 'application_id' - 'updated_at' - 'updated_by')
		              FROM applications a JOIN resource_conditions c ON c.application_id = a.id
		             WHERE a.route_id = r.id AND a.org_id = $1))::text,
		       ARRAY(SELECT 'u:' || u.user_id::text FROM user_application_assignments u
		               JOIN applications a ON a.id = u.application_id
		              WHERE a.route_id = r.id AND a.org_id = $1 AND u.org_id = $1
		             UNION ALL
		             SELECT 'g:' || g.group_id::text FROM group_application_assignments g
		               JOIN applications a ON a.id = g.application_id
		              WHERE a.route_id = r.id AND a.org_id = $1 AND g.org_id = $1)
		  FROM proxy_routes r
		 WHERE r.org_id = $1
		   AND (r.published_app_id = $2
		        OR r.id IN (SELECT route_id FROM discovered_paths WHERE app_id = $2 AND org_id = $1 AND route_id IS NOT NULL)
		        OR r.from_url = $3 OR starts_with(r.from_url, $3 || '/'))
		 ORDER BY r.created_at, r.id`, orgID, appID, fromURL, bareRoutePattern)
	if err != nil {
		return nil, nil, fmt.Errorf("read the application's routes: %w", err)
	}
	defer rows.Close()
	var own []*consolidationRoute
	for rows.Next() {
		r := &consolidationRoute{}
		if err := rows.Scan(&r.id, &r.name, &r.fromURL, &r.owner, &r.linked, &r.enabled, &r.onHost,
			&r.ziti, &r.browzer, &r.zitiService, &r.requireAuth, &r.pathRoute, &r.restricted, &r.restrictions, &r.assigned); err != nil {
			return nil, nil, fmt.Errorf("read the application's routes: %w", err)
		}
		if r.owner == appID || (r.owner == "" && r.linked) {
			own = append(own, r)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("read the application's routes: %w", err)
	}

	// Checked before anything is torn down.
	holder, err := s.enabledRouteOnHost(orgctx.WithBypassRLS(ctx), fromURL)
	if err != nil {
		return nil, nil, fmt.Errorf("check who serves %s: %w", fromURL, err)
	}
	if holder != nil {
		mine := false
		for _, r := range own {
			mine = mine || r.id == holder.ID
		}
		if !mine {
			return nil, nil, &routeHostTakenError{Holder: holder}
		}
	}
	if len(own) == 0 {
		return nil, nil, nil
	}

	// Keep the route that serves the host; else one that carries something.
	ranked := append([]*consolidationRoute(nil), own...)
	rank := func(r *consolidationRoute) int {
		n := 0
		for i, yes := range []bool{r.onHost, r.owner == appID, r.carries(), r.enabled && r.onHost} {
			if yes {
				n += 1 << i
			}
		}
		return n
	}
	sort.SliceStable(ranked, func(i, j int) bool { return rank(ranked[i]) > rank(ranked[j]) })
	keep := ranked[0]

	var lost []string
	for _, r := range own {
		if r != keep && r.lostIfDeleted(keep) {
			lost = append(lost, fmt.Sprintf("%q", r.name))
		}
	}
	if len(lost) > 0 {
		return nil, nil, &publishRefusedError{msg: fmt.Sprintf(
			"consolidating would delete %s and lose its assignments or restrictions; move them to route %q or remove them, then consolidate again",
			strings.Join(lost, ", "), keep.name)}
	}
	return own, keep, nil
}
