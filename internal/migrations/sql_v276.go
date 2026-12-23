package migrations

// Migration 276: a published application remembers its route.
//
// proxy_routes gains published_app_id. Publishing an application again updates
// the route that carries its id instead of replacing whatever is on the host.
//
// The backfill links the routes already published: first those one
// application's discovered paths point at, then those on an application's
// public host that carry the name or description the publish wrote. A route
// more than one application could claim is left unlinked, so a later publish
// onto its host is refused rather than taking it over.

var publishedAppRouteUp = `-- Migration 276: the published application a route was made for.
ALTER TABLE proxy_routes ADD COLUMN IF NOT EXISTS published_app_id UUID
  REFERENCES published_apps(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_proxy_routes_published_app ON proxy_routes(published_app_id)
  WHERE published_app_id IS NOT NULL;

UPDATE proxy_routes r
   SET published_app_id = d.app_id
  FROM (SELECT route_id, org_id, (array_agg(DISTINCT app_id))[1] AS app_id
          FROM discovered_paths
         WHERE route_id IS NOT NULL
         GROUP BY route_id, org_id
        HAVING COUNT(DISTINCT app_id) = 1) d
 WHERE r.id = d.route_id AND r.org_id = d.org_id AND r.published_app_id IS NULL;

UPDATE proxy_routes r
   SET published_app_id = c.app_id
  FROM (SELECT x.id AS route_id, (array_agg(pa.id))[1] AS app_id
          FROM proxy_routes x
          JOIN published_apps pa
            ON pa.org_id = x.org_id
           AND COALESCE(pa.public_host, '') <> ''
           AND x.from_url = 'https://' || pa.public_host
           AND (x.name = pa.name OR x.description = 'Published app "' || pa.name || '"')
         WHERE x.published_app_id IS NULL AND x.requires_application
         GROUP BY x.id
        HAVING COUNT(*) = 1) c
 WHERE r.id = c.route_id;
`

var publishedAppRouteDown = `-- Rollback migration 276.
DROP INDEX IF EXISTS idx_proxy_routes_published_app;
ALTER TABLE proxy_routes DROP COLUMN IF EXISTS published_app_id;
`
