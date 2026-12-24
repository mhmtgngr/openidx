-- Who can open each published application after the upgrade.
--
-- Run this BEFORE upgrading to the release that carries migration 272
-- (published_route_application). From that release a published application
-- admits only the people assigned to it, on every install, whatever
-- ACCESS_ASSIGNMENT_ENFORCE says. A row with no person, no group and no role
-- below is an application nobody will be able to open: assign people or groups
-- first (Applications page, or Manage Access on the route).
--
-- Read only. It runs on the schema before migration 272 (it does not use
-- proxy_routes.requires_application), and after it too.
--
--   psql "$DATABASE_URL" -f scripts/sql/published-app-assignment-report.sql
--
-- Run it as a superuser, a BYPASSRLS role, or an owner for which the setting
-- below still works (before migration 231). A role that row level security
-- filters returns no rows: no rows on an install that has published
-- applications means the wrong role, not that there is nothing to do.
--
-- "Published" is the backfill predicate of migration 272
-- (internal/migrations/sql_v272.go): keep the two in step.
--
-- Columns:
--   application   which application will decide the route: 'linked' (it has
--                 one), 'linked, disabled' (nobody gets in until it is
--                 enabled), or 'created by the upgrade'
--   people        people assigned to it, ended assignments not counted
--   groups        groups assigned to it, plus the groups the route's own
--                 allowed_groups and allowed_roles name that the upgrade assigns
--   roles         roles that will admit a person besides the assignments
--   sign_in_today 'off' when the route is served to anyone today (require_auth
--                 is false): after the upgrade a published application asks for
--                 sign-in and admits only the assigned. 'required' otherwise
--
-- The application's access conditions (device trust, risk, country, fresh
-- second factor), if it has any, bind as well.

SET app.bypass_rls = 'on';

WITH published AS (
    SELECT r.id, r.org_id, r.name, r.from_url, COALESCE(r.enabled, false) AS enabled,
           COALESCE(r.allowed_groups, '[]'::jsonb) AS allowed_groups,
           COALESCE(r.allowed_roles, '[]'::jsonb) AS allowed_roles,
           CASE WHEN COALESCE(r.require_auth, true) THEN 'required' ELSE 'off' END AS sign_in_today
      FROM proxy_routes r
     WHERE r.org_id IS NOT NULL
       AND (r.description LIKE 'Published app "%'
            OR EXISTS (SELECT 1 FROM published_apps pa
                        WHERE pa.org_id = r.org_id
                          AND COALESCE(pa.public_host, '') <> ''
                          AND r.from_url = 'https://' || pa.public_host)
            OR EXISTS (SELECT 1 FROM discovered_paths dp WHERE dp.route_id = r.id))
),
deciding AS (
    SELECT p.*,
           linked.any_linked,
           -- the application the proxy will ask: the route's enabled one, or,
           -- for a route with none linked, the unlinked tile the upgrade links
           CASE WHEN linked.any_linked THEN linked.app_id ELSE tile.id END AS app_id,
           CASE
             WHEN linked.any_linked AND linked.app_id IS NOT NULL THEN 'linked'
             WHEN linked.any_linked THEN 'linked, disabled'
             WHEN tile.id IS NULL THEN 'created by the upgrade'
             WHEN tile.enabled THEN 'linked'
             ELSE 'linked, disabled'
           END AS application
      FROM published p
     CROSS JOIN LATERAL (
           SELECT COUNT(*) > 0 AS any_linked,
                  (SELECT a.id FROM applications a WHERE a.route_id = p.id AND a.enabled ORDER BY a.id LIMIT 1) AS app_id
             FROM applications a WHERE a.route_id = p.id) linked
      LEFT JOIN applications tile
        ON NOT linked.any_linked
       AND tile.client_id = 'proxy-app-' || p.id::text
       AND tile.route_id IS NULL
       AND tile.org_id = p.org_id
),
counted AS (
    SELECT d.org_id, d.id AS route_id, d.name AS route_name, d.from_url, d.enabled AS route_enabled, d.application, d.sign_in_today,
           CASE WHEN d.application = 'linked, disabled' THEN 0 ELSE (
               SELECT COUNT(*) FROM user_application_assignments u
                WHERE u.application_id = d.app_id AND u.org_id = d.org_id
                  AND (u.expires_at IS NULL OR u.expires_at > NOW())) END AS people,
           CASE WHEN d.application = 'linked, disabled' THEN 0 ELSE (
               SELECT COUNT(*) FROM (
                   SELECT g.group_id FROM group_application_assignments g
                    WHERE g.application_id = d.app_id AND g.org_id = d.org_id
                   UNION
                   SELECT gr.id FROM groups gr
                    WHERE NOT d.any_linked AND gr.org_id = d.org_id
                      AND (d.allowed_groups ? gr.name::text OR d.allowed_roles ? gr.name::text)
               ) named) END AS groups,
           CASE
             WHEN d.application = 'linked, disabled' THEN ''
             WHEN EXISTS (SELECT 1 FROM resource_conditions c WHERE c.application_id = d.app_id) THEN
                  COALESCE((SELECT array_to_string(c.legacy_roles, ', ') FROM resource_conditions c WHERE c.application_id = d.app_id), '')
             WHEN d.any_linked THEN ''
             ELSE COALESCE((SELECT string_agg(rn.value, ', ' ORDER BY rn.value)
                              FROM jsonb_array_elements_text(d.allowed_roles) rn
                             WHERE NOT EXISTS (SELECT 1 FROM groups g WHERE g.name = rn.value AND g.org_id = d.org_id)), '')
           END AS roles
      FROM deciding d
)
SELECT org_id, route_id, route_name, from_url, route_enabled, application, people, groups, roles, sign_in_today
  FROM counted
 ORDER BY (people + groups = 0 AND roles = '') DESC, org_id, route_name, route_id;
