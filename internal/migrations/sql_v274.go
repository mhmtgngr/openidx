package migrations

// Migration 274: what a route does with a CORS preflight that carries no
// session.
//
// proxy_routes gains cors_preflight_mode. A preflight carries no cookie, so on
// an application's host the proxy has to decide it without knowing who asks:
//
//	refuse   the preflight is refused. The default, so no route starts to
//	         answer or forward preflights on upgrade.
//	proxy    the proxy answers it from the route's cors_allowed_origins, and
//	         the application is not asked.
//	forward  a preflight whose Origin is on cors_allowed_origins is sent to the
//	         application without asking for identity.

var corsPreflightModeUp = `-- Migration 274: how a route treats a CORS preflight without a session.
ALTER TABLE proxy_routes ADD COLUMN IF NOT EXISTS cors_preflight_mode TEXT NOT NULL DEFAULT 'refuse'
  CONSTRAINT proxy_routes_cors_preflight_mode_check CHECK (cors_preflight_mode IN ('refuse', 'proxy', 'forward'));
`

var corsPreflightModeDown = `ALTER TABLE proxy_routes DROP COLUMN IF EXISTS cors_preflight_mode;`
