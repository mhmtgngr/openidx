\getenv console_url CONSOLE_URL
\getenv admin_password ADMIN_PASSWORD
SET app.bypass_rls = 'on';
UPDATE oauth_clients c
   SET redirect_uris = (
         SELECT jsonb_agg(DISTINCT u)
           FROM jsonb_array_elements_text(
                  COALESCE(c.redirect_uris, '[]'::jsonb)
                  || jsonb_build_array(:'console_url' || '/login', :'console_url' || '/callback')) AS u),
       updated_at = now()
 WHERE c.client_id = 'admin-console'
   AND NOT (COALESCE(c.redirect_uris, '[]'::jsonb)
            @> jsonb_build_array(:'console_url' || '/login', :'console_url' || '/callback'));
\if :{?admin_password}
CREATE EXTENSION IF NOT EXISTS pgcrypto;
INSERT INTO mfa_policies (name, description, enabled, priority, conditions, required_methods, grace_period_hours, org_id)
SELECT 'Administrators: second factor',
       'Set at installation: an administrator signs in with an authenticator app, a passkey or a push device.',
       true, 10, '{"roles": ["admin", "super_admin"]}', '["totp", "webauthn", "push"]', 72, u.org_id
  FROM users u
 WHERE u.id = '00000000-0000-0000-0000-000000000001' AND u.password_changed_at IS NULL
   AND NOT EXISTS (SELECT 1 FROM mfa_policies p WHERE p.org_id = u.org_id);
UPDATE users
   SET password_hash = crypt(:'admin_password', gen_salt('bf', 12)),
       password_changed_at = now(),
       password_must_change = false,
       failed_login_count = 0,
       locked_until = NULL
 WHERE id = '00000000-0000-0000-0000-000000000001'
   AND password_changed_at IS NULL;
\endif
