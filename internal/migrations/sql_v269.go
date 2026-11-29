package migrations

// Migration 269: resource indicators (RFC 8707).
//
// A client may ask for a token for one resource, OpenIDX's MCP endpoint. The
// resource is decided at the authorization endpoint and rides with the grant,
// so the authorization code and every refresh token of the chain record it;
// the token endpoint mints the access token with it as aud. '' is a grant
// bound to no resource, which is every grant that exists before this.

var resourceIndicatorsUp = `-- Migration 269: resource indicators.
ALTER TABLE oauth_authorization_codes ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';
ALTER TABLE oauth_refresh_tokens ADD COLUMN IF NOT EXISTS resource TEXT NOT NULL DEFAULT '';
`

var resourceIndicatorsDown = `-- Rollback migration 269.
ALTER TABLE oauth_refresh_tokens DROP COLUMN IF EXISTS resource;
ALTER TABLE oauth_authorization_codes DROP COLUMN IF EXISTS resource;
`
