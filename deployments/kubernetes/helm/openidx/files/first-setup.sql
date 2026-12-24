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
UPDATE users
   SET password_hash = crypt(:'admin_password', gen_salt('bf', 12)),
       password_changed_at = now(),
       password_must_change = false,
       failed_login_count = 0,
       locked_until = NULL
 WHERE id = '00000000-0000-0000-0000-000000000001'
   AND password_changed_at IS NULL;
\endif
