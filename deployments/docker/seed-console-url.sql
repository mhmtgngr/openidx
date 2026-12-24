-- Lets the console sign in at the address this install is reached by
-- (psql -v console_url=https://...). The migrations register localhost only.
-- Adds what is missing and leaves the rest, so it runs on every `up`.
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
