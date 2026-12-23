package migrations

// Migration 275: a route can switch off two headers the proxy adds to an
// application's answer.
//
// When an application sends no X-Content-Type-Options, the proxy adds nosniff;
// when it sends no framing policy, the proxy adds frame-ancestors 'self'
// (proxy_headers.go). Each can be switched off per route. The columns are
// named for what is switched off, so the zero value keeps the headers on, for
// every route stored before this migration.

var proxyHeaderSwitchesUp = `-- Migration 275: per-route switches for the framing and sniffing headers.
ALTER TABLE proxy_routes ADD COLUMN IF NOT EXISTS frame_ancestors_off BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE proxy_routes ADD COLUMN IF NOT EXISTS nosniff_off BOOLEAN NOT NULL DEFAULT false;
`

var proxyHeaderSwitchesDown = `ALTER TABLE proxy_routes DROP COLUMN IF EXISTS frame_ancestors_off;
ALTER TABLE proxy_routes DROP COLUMN IF EXISTS nosniff_off;
`
