#!/usr/bin/env bash
# prod-up.sh — start the production Compose install and say where to sign in.
#
# Usage:
#   ./scripts/prod-up.sh --domain NAME       first run: NAME is what browsers type
#   ./scripts/prod-up.sh                     every run after it
#   ./scripts/prod-up.sh --letsencrypt MAIL  get the certificate from Let's Encrypt
#   ./scripts/prod-up.sh --reset-admin-password
#                                            give the admin a new random password
#
# What it does:
#   1. writes deployments/docker/.env from .env.production with random secrets
#      when there is none, readable by you only;
#   2. creates the data directories;
#   3. builds docker-compose.yml with docker-compose.prod.yml over it and starts
#      the database;
#   4. the first time, replaces the seeded admin's published password with a
#      random one and prints it, once. Nothing stores it. The services refuse
#      to start while the published one is in place;
#   5. starts the rest and waits until every service is healthy.
#
# Running it again is safe: it keeps the secrets, the data and the password.
#
# For automation:
#   OPENIDX_ADMIN_PASSWORD_FILE=PATH  write a new admin password to PATH (mode 600)
#                                     instead of printing it
#   PROD_WAIT_SECONDS=N               how long to wait for health (default 900)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR/../deployments/docker"

PROGRAM="prod-up"
ADMIN_ID="00000000-0000-0000-0000-000000000001"
WAIT_SECONDS="${PROD_WAIT_SECONDS:-900}"
die() { echo "prod-up: $*" >&2; exit 1; }
note() { echo "==> $*"; }
compose() { docker compose -f docker-compose.yml -f docker-compose.prod.yml "$@"; }
# shellcheck source=scripts/lib/compose-install.sh
. "$SCRIPT_DIR/lib/compose-install.sh"

domain="" email="" reset_password=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --domain) [ "$#" -ge 2 ] || die "--domain needs a name"; domain="$2"; shift 2 ;;
    --letsencrypt) [ "$#" -ge 2 ] || die "--letsencrypt needs a mail address"; email="$2"; shift 2 ;;
    --reset-admin-password) reset_password=1; shift ;;
    -h|--help) sed -n '2,/^set -euo pipefail/p' "$SCRIPT_DIR/prod-up.sh" | sed -e '$d' -e 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done
if [ -n "$domain" ] && ! [[ "$domain" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
  die "--domain must be a lower-case name such as openidx.example.com, without https:// or a port"
fi
if [ -n "$email" ] && ! [[ "$email" =~ ^[^[:space:]@|\&\\]+@[^[:space:]@|\&\\]+$ ]]; then
  die "--letsencrypt needs a mail address"
fi

# --- preflight ---------------------------------------------------------------
docker info >/dev/null 2>&1 || die "cannot reach the Docker daemon"
version="$(docker compose version --short 2>/dev/null || true)"
IFS=. read -r major minor _ <<<"${version#v}"
if [ "${major:-0}" -lt 2 ] || { [ "$major" -eq 2 ] && [ "${minor:-0}" -lt 24 ]; }; then
  die "Docker Compose ${version:-(missing)} is too old; this install needs 2.24.4 or later (!override and !reset)"
fi

env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }
env_set() { # the name exists in the template
  sed -i "s|^$1=.*|$1=$2|" .env
  grep -q "^$1=" .env || printf '%s=%s\n' "$1" "$2" >>.env
}

# --- settings ----------------------------------------------------------------
if [ ! -e .env ]; then
  [ -n "$domain" ] || die "first run: give the name browsers use, for example --domain openidx.example.com"
  # The database keeps the passwords it was created with.
  if [ -n "$(ls -A data/postgres 2>/dev/null)" ]; then
    die "deployments/docker/data/postgres holds a database but there is no .env. Restore the .env it was created with."
  fi
  note "Writing deployments/docker/.env with random secrets (values not shown)"
  (umask 077 && cp .env.production .env.new)
  bash "$SCRIPT_DIR/fill-env-secrets.sh" .env.new >/dev/null
  mv .env.new .env
else
  note "Using the existing deployments/docker/.env"
fi
[ -z "$domain" ] || env_set DOMAIN "$domain"
domain="$(env_get DOMAIN)"
if [ -n "$email" ]; then
  env_set CERTBOT_EMAIL "$email"
  profiles="$(env_get COMPOSE_PROFILES)"
  case ",$profiles," in
    *,letsencrypt,*) ;;
    *) env_set COMPOSE_PROFILES "${profiles:+$profiles,}letsencrypt" ;;
  esac
fi

mkdir -p data/postgres data/redis data/elasticsearch data/etcd data/certbot data/tls data/apps-tls backups/postgres
# Elasticsearch runs as uid 1000 and does not take over a directory it is given.
if [ "$(stat -c %u data/elasticsearch)" != 1000 ]; then
  docker run --rm --entrypoint chown -v "$PWD/data/elasticsearch:/d" alpine/openssl:3.5.4 1000:0 /d
fi

compose config -q || die "the compose files do not resolve with this .env (above). A .env from an older version may lack a name; compare it with .env.production."

# --- start -------------------------------------------------------------------
start() {
  compose up -d "$@" && return 0
  compose ps -a >&2 || true
  die "docker compose up failed (above). The log of a service that stops says why: docker logs openidx-<service>"
}
note "Starting the database; the first run builds the images, which takes a while"
start seed
[ "$(docker wait openidx-seed)" = 0 ] || { docker logs --tail 30 openidx-seed >&2; die "the database could not be seeded (above)"; }
set_first_admin_password
# Said now: if a service then fails to start, the password is already in place.
printf '\n  Sign in   admin\n%s\n\n' "$password_line"
note "Starting the services"
start
wait_until_healthy

cat <<EOT

OpenIDX is running.

  Console   https://$domain
  Sign in   admin, with the password above

  First, enrol a second factor under My Security, then sign out and in again:
  administrative changes need one that was verified in the last 15 minutes.
  On a new installation an administrator without one can sign in for 72 hours.
EOT
if [ ! -s "data/tls/fullchain.pem" ] && [ -z "$(env_get CERTBOT_EMAIL)" ]; then
  cat <<'EOT'

  Browsers warn about the certificate: it is the install's own. Put yours in
  deployments/docker/data/tls (fullchain.pem, privkey.pem; no restart needed),
  or run ./scripts/prod-up.sh --letsencrypt you@example.com
EOT
fi
