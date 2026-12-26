#!/bin/sh
# Sets guacadmin's password in Guacamole's database to GUACAMOLE_ADMIN_PASSWORD.
# Fails when the account is not there, so Guacamole does not start with the
# schema's default password (docker-compose.prod.yml waits for this).
set -eu
changed=$(psql "$GUACAMOLE_DATABASE_URL" -v ON_ERROR_STOP=1 -qtA -v pw="$GUACAMOLE_ADMIN_PASSWORD" <<'SQL'
UPDATE guacamole_user u
   SET password_salt = s.salt,
       password_hash = sha256(convert_to(:'pw' || upper(encode(s.salt, 'hex')), 'UTF8')),
       password_date = now()
  FROM guacamole_entity e,
       (SELECT sha256(convert_to(gen_random_uuid()::text, 'UTF8')) AS salt) s
 WHERE e.entity_id = u.entity_id AND e.name = 'guacadmin' AND e.type = 'USER'
RETURNING 1;
SQL
)
[ "$changed" = 1 ] || { echo "guacadmin is not in Guacamole's database" >&2; exit 1; }
echo "guacadmin has the configured password"
