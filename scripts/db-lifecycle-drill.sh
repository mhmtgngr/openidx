#!/usr/bin/env bash
# Restores a backup and upgrades a database, for real, and checks the result.
#
#   scripts/db-lifecycle-drill.sh restore    every way this repository backs up:
#                                            back up, damage, restore, compare
#   scripts/db-lifecycle-drill.sh upgrade    the previous release's database,
#                                            brought to this tree by its migrations
#                                            (DRILL_FROM=vX.Y.Z: that release's)
#
# It CREATES AND DROPS databases and roles, so point it at a server that holds
# nothing: DRILL_DSN, a superuser's address without a database name, e.g.
# postgres://postgres:postgres@127.0.0.1:5432
#
# Needs go, git and the PostgreSQL client tools of the server's major version.
set -euo pipefail

mode="${1:?restore or upgrade}"
ADMIN="${DRILL_DSN:?a superuser address of a throwaway server, without a database}"
cd "$(dirname "$0")/.."

server="${ADMIN##*@}"
work="$(mktemp -d)"
DB=openidx_drill
# The chart's shape: the owner is no superuser. It has BYPASSRLS, without which
# a dump of tables under FORCE ROW LEVEL SECURITY is refused.
OWNER="postgres://openidx_drill_owner:dr%40ill@$server/$DB?sslmode=disable"
APP="postgres://openidx_app:app@$server/$DB?sslmode=disable"

previous_tree=""
pids=()
cleanup() {
  for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
  [ -z "$previous_tree" ] || git worktree remove --force "$previous_tree" 2>/dev/null || true
  admin -c "DROP DATABASE IF EXISTS $DB WITH (FORCE)" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

failed=0
ok() { echo "  ok    $1"; }
bad() { echo "  FAIL  $1"; failed=1; }
admin() { psql -X -q -v ON_ERROR_STOP=1 "$ADMIN/postgres" "$@"; }
owner() { psql -X -q -v ON_ERROR_STOP=1 -At "$OWNER" "$@"; }

# An empty database, and the roles the chart's bootstrap Job creates.
new_database() {
  admin <<SQL
SET client_min_messages = warning;
DROP DATABASE IF EXISTS $DB WITH (FORCE);
DO \$\$
DECLARE r record;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openidx_drill_owner') THEN
    CREATE ROLE openidx_drill_owner LOGIN PASSWORD 'dr@ill' NOSUPERUSER NOCREATEROLE CREATEDB BYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openidx_app') THEN
    CREATE ROLE openidx_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openidx_bypass') THEN
    CREATE ROLE openidx_bypass LOGIN NOSUPERUSER BYPASSRLS NOCREATEDB NOCREATEROLE INHERIT IN ROLE openidx_app;
  END IF;
  FOR r IN SELECT * FROM (VALUES ('openidx_issue', '2s', '60s'), ('openidx_admin', '10s', '120s'), ('openidx_event', '30s', '300s')) AS t(rolename, stmt_timeout, idle_timeout) LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.rolename) THEN
      EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE INHERIT IN ROLE openidx_app', r.rolename);
    END IF;
    EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', r.rolename, r.stmt_timeout);
    EXECUTE format('ALTER ROLE %I SET idle_in_transaction_session_timeout = %L', r.rolename, r.idle_timeout);
  END LOOP;
END
\$\$;
ALTER ROLE openidx_app PASSWORD 'app';
CREATE DATABASE $DB OWNER openidx_drill_owner;
SQL
}

# Rows of a second organization next to what the migrations seed.
seed() {
  owner <<'SQL'
INSERT INTO organizations (id, name, slug) VALUES ('00000000-0000-0000-0000-0000000000d1', 'Drill', 'drill');
INSERT INTO users (username, email, first_name, last_name, org_id)
  SELECT 'drill' || n, 'drill' || n || '@example.com', 'Çağrı', E'O''Neil\n' || n, '00000000-0000-0000-0000-0000000000d1'
  FROM generate_series(1, 500) n;
SQL
}

# schema: definitions, grants and policies. PostgreSQL writes the casts and
# brackets of a list differently once it has read its own dump, so those are
# left out. rows: one line per table.
schema() {
  pg_dump --schema-only "$OWNER" | grep -v -E '^(--|\\(un)?restrict|$)' |
    sed -E 's/::(character varying|text)(\[\])?//g; s/[()]//g'
}
rows() {
  owner -c "SELECT format('SELECT %L, count(*), md5(coalesce(string_agg(t::text, chr(10) ORDER BY t::text), '''')) FROM public.%I t;', tablename, tablename) FROM pg_tables WHERE schemaname = 'public' ORDER BY 1" | owner
}

# The services' role reads its organization's people, and only theirs.
app_reads() {
  psql -X -q -At -v ON_ERROR_STOP=1 "$APP" \
    -c "SET app.org_id = '00000000-0000-0000-0000-0000000000d1'" \
    -c "SELECT count(*) FROM users" 2>&1 | tail -1
}

same() { # what, before, after
  if diff "$2" "$3" >"$work/diff"; then ok "$1"; else
    bad "$1"
    head -10 "$work/diff"
  fi
}

restore_drill() {
  go build -o "$work/migrate" ./cmd/migrate
  go build -o "$work/backup" ./cmd/backup
  export BACKUP_DIR="$work/backups" LOG_LEVEL=error BACKUP_ENCRYPTION_KEY=drill-passphrase
  local host="${server%%:*}" port="${server##*:}"
  local super superpw
  super="$(sed -E 's#.*://([^:@]+).*#\1#' <<<"$ADMIN")"
  superpw="$(sed -E 's#.*://[^:]+:([^@]+)@.*#\1#' <<<"$ADMIN")"

  new_database
  DATABASE_URL="$OWNER" "$work/migrate" up >"$work/log" 2>&1 || { tail -5 "$work/log"; exit 1; }
  seed
  schema >"$work/schema.before"
  rows >"$work/rows.before"
  [ "$(app_reads)" = 500 ] || { echo "the drill's own check does not work: the app role reads $(app_reads)"; exit 1; }

  damage() {
    owner -c "SET client_min_messages = warning" -c "DELETE FROM users WHERE username LIKE 'drill%'" \
      -c "UPDATE organizations SET name = 'damaged'" -c "DROP TABLE audit_events CASCADE" \
      -c "CREATE TABLE left_behind (id int)"
  }
  check() {
    schema >"$work/schema.after"
    rows >"$work/rows.after"
    same "$1: every definition, policy and grant is back" "$work/schema.before" "$work/schema.after"
    same "$1: every row of every table is back" "$work/rows.before" "$work/rows.after"
    local n
    n="$(app_reads)"
    if [ "$n" = 500 ]; then ok "$1: the services' role reads its organization"; else bad "$1: the services' role reads: $n"; fi
  }
  backup_tool() { DATABASE_URL="$OWNER" "$work/backup" "$@" >"$work/log" 2>&1; }

  echo "== backup create / restore (the chart's CronJob)"
  backup_tool create drill || { cat "$work/log"; exit 1; }
  damage
  echo yes | backup_tool restore drill.sql.gz.enc || { tail -5 "$work/log"; bad "restore exited non-zero"; }
  check "over a damaged database"

  new_database
  DATABASE_URL="$OWNER" "$work/migrate" up >"$work/log" 2>&1
  echo yes | backup_tool restore drill.sql.gz.enc || { tail -5 "$work/log"; bad "restore exited non-zero"; }
  check "on a new server"

  # A backup that cannot be restored must say so and leave the database alone.
  { pg_dump --no-owner "$OWNER"; echo "INSERT INTO no_such_table VALUES (1);"; } | gzip >"$BACKUP_DIR/broken.sql.gz"
  if echo yes | backup_tool restore broken.sql.gz; then bad "a failing restore reported success"; else ok "a failing restore is reported"; fi
  check "after a failed restore"

  # Backups older than this drill carry no grants.
  pg_dump --no-owner --no-acl "$OWNER" | gzip >"$BACKUP_DIR/old.sql.gz"
  echo yes | backup_tool restore old.sql.gz || { tail -5 "$work/log"; bad "restore exited non-zero"; }
  if [ "$(app_reads)" = 500 ]; then ok "a backup without grants: the services' role reads its organization"; else bad "a backup without grants: the services' role reads: $(app_reads)"; fi
  echo yes | backup_tool restore drill.sql.gz.enc

  # A server whose database belongs to somebody else. The backup names its owner
  # in the default privileges.
  admin <<SQL
DO \$\$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openidx_drill_other') THEN
    CREATE ROLE openidx_drill_other LOGIN PASSWORD 'other' NOSUPERUSER NOCREATEROLE BYPASSRLS;
  END IF;
END \$\$;
DROP DATABASE $DB WITH (FORCE);
CREATE DATABASE $DB OWNER openidx_drill_other;
SQL
  if (
    export DATABASE_URL="postgres://openidx_drill_other:other@$server/$DB?sslmode=disable"
    "$work/migrate" up && echo yes | "$work/backup" restore drill.sql.gz.enc
  ) >"$work/log" 2>&1 && [ "$(app_reads)" = 500 ]; then ok "under another owner: the services' role reads its organization"; else
    tail -5 "$work/log"
    bad "under another owner: the services' role reads: $(app_reads)"
  fi
  new_database
  DATABASE_URL="$OWNER" "$work/migrate" up >"$work/log" 2>&1
  echo yes | backup_tool restore drill.sql.gz.enc || { tail -5 "$work/log"; bad "restore exited non-zero"; }

  echo "== scripts/backup-postgres.sh / restore-postgres.sh"
  export PGHOST="$host" PGPORT="$port" PGUSER="$super" PGPASSWORD="$superpw" PGDATABASE="$DB"
  BACKUP_DIR="$work/dumps" scripts/backup-postgres.sh >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
  damage
  echo yes | scripts/restore-postgres.sh "$work"/dumps/*.dump >"$work/log" 2>&1 || { tail -5 "$work/log"; bad "restore exited non-zero"; }
  check "restore-postgres.sh"
  pg_dump -Fc --no-acl -f "$work/old.dump"
  echo yes | scripts/restore-postgres.sh "$work/old.dump" >"$work/log" 2>&1 || { tail -5 "$work/log"; bad "restore exited non-zero"; }
  check "restore-postgres.sh, a backup without grants"

  echo "== deployments/docker/scripts/backup.sh (the production Compose install)"
  POSTGRES_HOST="$host" POSTGRES_PORT="$port" POSTGRES_USER="$super" POSTGRES_PASSWORD="$superpw" POSTGRES_DB="$DB" \
    BACKUP_DIR="$work/compose" sh deployments/docker/scripts/backup.sh >"$work/log" 2>&1 || { cat "$work/log"; exit 1; }
  damage
  # The command README.PRODUCTION.md gives.
  gunzip -c "$work"/compose/*.sql.gz | psql -X -q -d postgres -v ON_ERROR_STOP=1 >"$work/log" 2>&1 || { tail -5 "$work/log"; bad "restore exited non-zero"; }
  check "backup.sh"
}

upgrade_drill() {
  # A finished release: git sorts v2.0.0-rc.1 after v2.0.0.
  local previous="${DRILL_FROM:-$(git tag --list 'v[0-9]*' --sort=-v:refname | grep -E '^v[0-9.]+$' | head -1)}"
  [ -n "$previous" ] || { echo "no release tag here; fetch the tags"; exit 1; }
  echo "== $previous to this tree"
  previous_tree="$work/previous"
  git worktree add --quiet --detach "$previous_tree" "$previous"
  (cd "$previous_tree" && go build -o "$work/migrate-previous" ./cmd/migrate)
  go build -o "$work/migrate" ./cmd/migrate

  new_database
  DATABASE_URL="$OWNER" "$work/migrate" up >"$work/log" 2>&1 || { tail -5 "$work/log"; exit 1; }
  schema >"$work/schema.fresh"

  new_database
  DATABASE_URL="$OWNER" "$work/migrate-previous" up >"$work/log" 2>&1 || { tail -5 "$work/log"; exit 1; }
  seed
  # What people and applications sign in with, as the previous release stored it.
  local kept="SELECT 'user', id::text, username, email, password_hash, org_id::text FROM users
    UNION ALL SELECT 'org', id::text, name, slug, '', '' FROM organizations
    UNION ALL SELECT 'client', id::text, client_id, client_secret, redirect_uris::text, org_id::text FROM oauth_clients
    UNION ALL SELECT 'role', id::text, name, '', '', org_id::text FROM roles
    UNION ALL SELECT 'member', user_id::text, role_id::text, '', '', '' FROM user_roles ORDER BY 1, 2, 3"
  owner -c "$kept" >"$work/kept.before"
  [ "$(wc -l <"$work/kept.before")" -gt 500 ] || { echo "the previous release's database was not seeded"; exit 1; }

  if DATABASE_URL="$OWNER" "$work/migrate" up >"$work/log" 2>&1; then ok "the migrations apply"; else
    tail -5 "$work/log"
    bad "the migrations do not apply"
    return
  fi
  owner -c "$kept" >"$work/kept.after"
  # A migration may add rows; it may not lose or change these.
  comm -23 <(sort "$work/kept.before") <(sort "$work/kept.after") >"$work/lost"
  if [ -s "$work/lost" ]; then
    bad "$(wc -l <"$work/lost") people, organizations, clients or roles were lost or changed"
    cut -c1-60 "$work/lost" | head -10
  else ok "people, organizations, clients, roles and memberships are unchanged"; fi
  # The previous migrator's lock, which nothing reads any more.
  owner -c "SET client_min_messages = warning" -c "DROP TABLE IF EXISTS schema_migration_lock"
  schema >"$work/schema.upgraded"
  same "an upgraded database is defined as a new one is" "$work/schema.fresh" "$work/schema.upgraded"
  if [ "$(app_reads)" = 500 ]; then ok "the services' role reads its organization"; else bad "the services' role reads: $(app_reads)"; fi
}

case "$mode" in
restore) restore_drill ;;
upgrade) upgrade_drill ;;
*)
  echo "restore or upgrade" >&2
  exit 64
  ;;
esac
[ "$failed" = 0 ] || { echo "The drill failed."; exit 1; }
echo "The drill passed."
