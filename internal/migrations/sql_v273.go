package migrations

// Migration 273: the address a published target was judged at.
//
// Where the access service does not make a connection itself (router-hosted,
// BrowZer hop and edge routes), it writes the target to another component. The
// address written is the one judged when the route was saved, so that a name
// which later moves is not followed there. target_pin records it as
// "<host> <address>"; it applies only while to_url still names that host. Empty
// means no pin: an address literal needs none, and a route stored before this
// migration is judged again each time its target is written out, until it is
// saved again.

var routeTargetPinUp = `-- Migration 273: the judged address of a route's target.
ALTER TABLE proxy_routes ADD COLUMN IF NOT EXISTS target_pin TEXT NOT NULL DEFAULT '';
`

var routeTargetPinDown = `ALTER TABLE proxy_routes DROP COLUMN IF EXISTS target_pin;
`
