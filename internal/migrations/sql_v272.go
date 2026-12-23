package migrations

// Migration 272: a published app's route is decided by its application.
//
// proxy_routes gains requires_application, the durable mark of a route the
// publish paths made. The publish paths write the route and its application in
// one transaction, so a new publish always has one; a route with the mark and
// no enabled application admits nobody under enforcement.
//
// The backfill marks the routes the publish paths made (by their description,
// their published app's public host, or their discovered paths) and links each
// one that has no enabled application to one: a new application, or the
// unlinked launcher tile an administrator's route edit wrote. Nobody is
// assigned. The route's own allowed groups and roles are carried over to the
// linked application, as migration 229 did for the routes it found, so the
// people the route already named keep access; every link is recorded in
// migration_notes. Default false, so no route changes on upgrade except through
// the backfill.

var publishedRouteApplicationUp = `-- Migration 272: published routes and their applications.
ALTER TABLE proxy_routes ADD COLUMN IF NOT EXISTS requires_application BOOLEAN NOT NULL DEFAULT false;

-- 1. The routes the publish paths made. Any one signal is enough.
UPDATE proxy_routes r
   SET requires_application = true
 WHERE r.org_id IS NOT NULL
   AND (r.description LIKE 'Published app "%'
        OR EXISTS (SELECT 1 FROM published_apps pa
                    WHERE pa.org_id = r.org_id
                      AND COALESCE(pa.public_host, '') <> ''
                      AND r.from_url = 'https://' || pa.public_host)
        OR EXISTS (SELECT 1 FROM discovered_paths dp WHERE dp.route_id = r.id));

-- 2. Link or create each marked route's application, with nobody assigned,
--    note each link, and carry the route's groups and roles over to the
--    applications linked here (the data-modifying CTEs all run).
WITH linked AS (
  INSERT INTO applications (id, client_id, name, description, type, protocol, base_url, redirect_uris, enabled, route_id, org_id)
  SELECT gen_random_uuid(), 'proxy-app-' || r.id::text, r.name, COALESCE(r.description, ''), 'proxy', 'proxy',
         r.from_url || '/', '{}', true, r.id, r.org_id
    FROM proxy_routes r
   WHERE r.requires_application
     AND NOT EXISTS (SELECT 1 FROM applications a WHERE a.route_id = r.id)
  ON CONFLICT (client_id) DO UPDATE SET route_id = EXCLUDED.route_id, updated_at = NOW()
    WHERE applications.route_id IS NULL AND applications.org_id = EXCLUDED.org_id
  RETURNING id, route_id, org_id
),
noted AS (
  INSERT INTO migration_notes (migration, org_id, subject, note)
  SELECT 272, l.org_id, 'application:' || l.id::text,
         'published route ' || l.route_id::text || ' had no enabled application; migration 272 linked one and assigned nobody new. Check who is assigned to it.'
    FROM linked l
  RETURNING subject
),
granted AS (
  INSERT INTO group_application_assignments (group_id, application_id, org_id)
  SELECT DISTINCT g.id, l.id, l.org_id
    FROM linked l
    JOIN proxy_routes r ON r.id = l.route_id
    CROSS JOIN LATERAL (
      SELECT value FROM jsonb_array_elements_text(COALESCE(r.allowed_groups, '[]'::jsonb))
      UNION
      SELECT value FROM jsonb_array_elements_text(COALESCE(r.allowed_roles, '[]'::jsonb))
    ) names(name)
    JOIN groups g ON g.name = names.name AND g.org_id = l.org_id
  ON CONFLICT (group_id, application_id) DO NOTHING
  RETURNING application_id
)
INSERT INTO resource_conditions (application_id, org_id, require_device_trust, max_risk_score, allowed_countries, legacy_roles)
SELECT l.id, l.org_id,
       COALESCE(r.require_device_trust, false),
       NULLIF(COALESCE(r.max_risk_score, 100), 100),
       COALESCE((SELECT array_agg(value) FROM jsonb_array_elements_text(COALESCE(r.allowed_countries, '[]'::jsonb))), '{}'),
       COALESCE((SELECT array_agg(value) FROM jsonb_array_elements_text(COALESCE(r.allowed_roles, '[]'::jsonb)) rn
                  WHERE NOT EXISTS (SELECT 1 FROM groups g WHERE g.name = rn.value AND g.org_id = l.org_id)), '{}')
  FROM linked l
  JOIN proxy_routes r ON r.id = l.route_id
ON CONFLICT (application_id) DO NOTHING;
`

var publishedRouteApplicationDown = `-- Rollback migration 272.
-- The applications stay: removing them would reopen the routes.
DELETE FROM migration_notes WHERE migration = 272;
ALTER TABLE proxy_routes DROP COLUMN IF EXISTS requires_application;
`
