package migrations

// Migration v289 -- the openidx-cli public OAuth client, for the end-user
// commands of cmd/openidx ("openidx login").
//
// It signs in through the system browser with PKCE and takes the answer on a
// port of 127.0.0.1 the system chooses, so its redirect is registered without
// a port and the server accepts any (RFC 8252 §7.3). None of the clients
// seeded before fits: openidx-desktop registers one fixed port and is the
// Windows agent's, openidx-mobile redirects to the app's own scheme.
//
// api_access is set here because the column's default is false (v205) and the
// commands call OpenIDX's own APIs as the signed-in person. Lifetimes follow
// the mobile app's (v187): 14 days per refresh token, 90 days for the family.
//
// Like the other seeds, the row is the default organization's. Another
// organization registers a client of its own and passes --client-id.

var cliClientUp = `-- Migration 289: openidx-cli public OAuth client (PKCE, loopback redirect, any port).
INSERT INTO oauth_clients (id, client_id, client_secret, name, description, type, redirect_uris, grant_types, response_types, scopes, pkce_required, allow_refresh_token, access_token_lifetime, refresh_token_lifetime, refresh_token_max_lifetime, api_access) VALUES
('80000000-0000-0000-0000-000000000008', 'openidx-cli', NULL, 'OpenIDX CLI', 'The openidx command line (native/public PKCE client)', 'public',
 '["http://127.0.0.1/callback"]'::jsonb,
 '["authorization_code", "refresh_token"]'::jsonb,
 '["code"]'::jsonb,
 '["openid", "profile", "email", "offline_access"]'::jsonb,
 true, true, 3600, 1209600, 7776000, true)
ON CONFLICT DO NOTHING;`

var cliClientDown = `-- Rollback 289.
DELETE FROM oauth_clients WHERE id = '80000000-0000-0000-0000-000000000008';`
