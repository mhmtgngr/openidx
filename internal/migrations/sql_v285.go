package migrations

// Migration 285: SAML sign-on that starts at the service provider.
//
// A SAML service provider signs people in under the same rules as an
// application: who is assigned to it, what factor it asks for. Those rules are
// read from an application row whose client_id is "saml:<service provider id>"
// (internal/oauth/saml_sso.go). Registering a service provider writes the row
// from now on; this writes it for the ones already registered. It assigns
// nobody and requires no assignment, as a new application does not. No OAuth
// client is created, so the row cannot be used to obtain a token.
//
// saml_sessions also records which sign-in an assertion was issued from, so a
// logout from the service provider can end that sign-in.
var samlSignOnUp = `-- Migration 285: SAML applications and the sign-in behind a SAML session.
ALTER TABLE saml_sessions ADD COLUMN IF NOT EXISTS idp_session_id UUID;

INSERT INTO applications (id, client_id, name, description, type, protocol, base_url, redirect_uris, enabled, org_id)
SELECT gen_random_uuid(), 'saml:' || sp.id::text, sp.name, COALESCE(sp.description, ''), 'web', 'saml', '', '{}', true, sp.org_id
  FROM saml_service_providers sp
 WHERE sp.org_id IS NOT NULL
ON CONFLICT (client_id) DO NOTHING;
`

var samlSignOnDown = `-- Rollback 285.
DELETE FROM applications WHERE protocol = 'saml' AND client_id LIKE 'saml:%';
ALTER TABLE saml_sessions DROP COLUMN IF EXISTS idp_session_id;
`
