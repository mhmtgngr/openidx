#!/usr/bin/env bash
# lite-up.sh — start the OpenIDX lite install and say where to sign in.
#
# Usage:
#   ./scripts/lite-up.sh                         first run, and every run after it
#   ./scripts/lite-up.sh --url URL               the address browsers use to reach the
#                                                console (default http://localhost:3000)
#   ./scripts/lite-up.sh --with COMPONENT        add an optional component; repeatable:
#                                                elasticsearch, guacamole, ziti, observability
#   ./scripts/lite-up.sh --without COMPONENT     take one out again
#   ./scripts/lite-up.sh --reset-admin-password  give the admin a new random password
#
# What it does:
#   1. writes .env with random secrets (scripts/generate-secrets.sh) when there
#      is none, readable by you only;
#   2. records the URL and the components you chose in .env;
#   3. starts deployments/docker/docker-compose.lite.yml and waits until every
#      service reports healthy and every setup job has finished;
#   4. the first time, gives the seeded admin a random password and prints it,
#      once. Nothing stores it.
#
# Running it again is safe: it keeps the secrets and the admin password, and
# changes only what you ask for. It prints no secret except that one-time
# admin password.
#
# For automation:
#   OPENIDX_ADMIN_PASSWORD_FILE=PATH  write a new admin password to PATH (mode 600)
#                                     instead of printing it
#   LITE_WAIT_SECONDS=N               how long to wait for health (default 600)
#   OPENIDX_VERSION, OPENIDX_IMAGE_REGISTRY
#                                     pick other images (see the compose file)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

COMPOSE_FILE="deployments/docker/docker-compose.lite.yml"
# Application hosts (slice 4a): added to the compose command only when the apps
# domain is set, because it publishes the application port.
APPS_OVERRIDE="deployments/docker/docker-compose.lite.apps.yml"
ENV_FILE="$REPO_ROOT/.env"
COMPOSE_ENV="$REPO_ROOT/deployments/docker/.env"
PROJECT="openidx-lite"
COMPONENTS="elasticsearch guacamole ziti observability"
ADMIN_ID="00000000-0000-0000-0000-000000000001"
WAIT_SECONDS="${LITE_WAIT_SECONDS:-600}"

PROGRAM="lite-up"
die() { echo "lite-up: $*" >&2; exit 1; }
note() { echo "==> $*"; }
# shellcheck source=scripts/lib/compose-install.sh
. "$SCRIPT_DIR/lib/compose-install.sh"

usage() {
  sed -n '2,/^set -euo pipefail/p' "${BASH_SOURCE[0]}" | sed -e '$d' -e 's/^# \{0,1\}//'
}

# --- arguments ---------------------------------------------------------------
url_arg=""
reset_password=0
with=()
without=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --url) [ "$#" -ge 2 ] || die "--url needs a value"; url_arg="$2"; shift 2 ;;
    --url=*) url_arg="${1#--url=}"; shift ;;
    --with) [ "$#" -ge 2 ] || die "--with needs a component"; with+=("$2"); shift 2 ;;
    --with=*) with+=("${1#--with=}"); shift ;;
    --without) [ "$#" -ge 2 ] || die "--without needs a component"; without+=("$2"); shift 2 ;;
    --without=*) without+=("${1#--without=}"); shift ;;
    --reset-admin-password) reset_password=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

is_component() {
  local c
  for c in $COMPONENTS; do [ "$c" = "$1" ] && return 0; done
  return 1
}
for c in ${with[@]+"${with[@]}"} ${without[@]+"${without[@]}"}; do
  is_component "$c" || die "unknown component '$c'; choose from: $COMPONENTS"
done

if [ -n "$url_arg" ]; then
  url_arg="${url_arg%/}"
  [[ "$url_arg" =~ ^https?://[][A-Za-z0-9.:_-]+$ ]] \
    || die "--url must be scheme://host[:port] with no path, e.g. http://203.0.113.10:3000"
fi

# --- preflight ---------------------------------------------------------------
command -v docker >/dev/null 2>&1 || die "docker is not installed: https://docs.docker.com/engine/install/"
if ! docker info >/dev/null 2>&1; then
  die "cannot reach the Docker daemon. Start it, or add your user to the docker group (then log in again), or run this with sudo."
fi
compose_version="$(docker compose version --short 2>/dev/null || true)"
compose_version="${compose_version#v}"
[ -n "$compose_version" ] || die "the Docker Compose plugin is missing (docker compose version failed): https://docs.docker.com/compose/install/linux/"
IFS=. read -r cv_major cv_minor _ <<< "$compose_version"
if [ "${cv_major:-0}" -lt 2 ] || { [ "${cv_major:-0}" -eq 2 ] && [ "${cv_minor:-0}" -lt 20 ]; }; then
  die "Docker Compose $compose_version is too old; the lite install needs 2.20 or later (optional dependencies)"
fi

mem_bytes="$(docker info --format '{{.MemTotal}}' 2>/dev/null || echo 0)"
case "$mem_bytes" in ''|*[!0-9]*) mem_bytes=0 ;; esac
if [ "$mem_bytes" -gt 0 ] && [ "$mem_bytes" -lt $((3500 * 1024 * 1024)) ]; then
  echo "warning: Docker has $((mem_bytes / 1024 / 1024)) MiB of memory; the lite install is sized for 4 GB." >&2
fi
arch="$(docker info --format '{{.Architecture}}' 2>/dev/null || echo unknown)"
case "$arch" in
  x86_64|amd64) ;;
  *) echo "warning: this host is $arch. The published images carry amd64 binaries, so they run here only under emulation." >&2 ;;
esac

COMPOSE_ARGS=(-f "$COMPOSE_FILE")
compose() { docker compose "${COMPOSE_ARGS[@]}" "$@"; }

# --- secrets -----------------------------------------------------------------
if [ ! -e "$ENV_FILE" ]; then
  # A database volume without the .env that created it cannot be opened: the
  # passwords in it are the ones that .env held.
  if docker volume inspect "${PROJECT}_postgres_data" >/dev/null 2>&1; then
    die "there is lite data (volume ${PROJECT}_postgres_data) but no .env. Restore the .env it was created with, or delete the data with: docker compose -f $COMPOSE_FILE down -v"
  fi
  note "Writing .env with random secrets (scripts/generate-secrets.sh; values not shown)"
  gen_err="$(mktemp)"
  # generate-secrets.sh prints the first characters of each secret; keep them
  # off the screen and out of any log this runs into.
  if ! bash "$SCRIPT_DIR/generate-secrets.sh" >/dev/null 2>"$gen_err"; then
    cat "$gen_err" >&2
    rm -f "$gen_err"
    die "scripts/generate-secrets.sh failed"
  fi
  rm -f "$gen_err"
  chmod 600 "$ENV_FILE"
else
  note "Using the existing .env"
fi

# Compose reads .env from the directory holding the compose file.
if [ ! -e "$COMPOSE_ENV" ]; then
  ln -s ../../.env "$COMPOSE_ENV" 2>/dev/null || cp "$ENV_FILE" "$COMPOSE_ENV"
fi

env_get() { # env_get KEY -> the value in .env, empty when absent
  sed -n "s/^$1=//p" "$ENV_FILE" | tail -n 1
}

# The application port is published only with the apps domain. The shell
# variable wins over .env, as it does for compose's own interpolation.
if [ -n "${OPENIDX_APPS_DOMAIN:-$(env_get OPENIDX_APPS_DOMAIN)}" ]; then
  COMPOSE_ARGS+=(-f "$APPS_OVERRIDE")
  apps_port="${OPENIDX_APPS_PORT:-$(env_get OPENIDX_APPS_PORT)}"
  if [ -n "$apps_port" ] && [ "$apps_port" != "443" ]; then
    echo "warning: OPENIDX_APPS_PORT is $apps_port. Sign-in on an application host works only on browser port 443:" >&2
    echo "warning: put something in front that forwards 443 to $apps_port, or remove OPENIDX_APPS_PORT." >&2
  fi
fi

# env_set KEY VALUE: replace or append one line. Written to a temporary file
# and moved into place, so an interrupted run never leaves half a .env; the
# temporary file is created owner-only, and so is the result.
ENV_TMP=""
trap '[ -z "$ENV_TMP" ] || rm -f "$ENV_TMP"' EXIT
env_set() {
  local key="$1" value="$2"
  if [ "$(env_get "$key")" = "$value" ] && grep -q "^$key=" "$ENV_FILE"; then
    return 0
  fi
  ENV_TMP="$(umask 077 && mktemp "$ENV_FILE.XXXXXX")"
  awk -v k="$key" -v v="$value" '
    BEGIN { done = 0 }
    index($0, k "=") == 1 { if (!done) { print k "=" v; done = 1 } ; next }
    { print }
    END { if (!done) print k "=" v }
  ' "$ENV_FILE" > "$ENV_TMP"
  mv "$ENV_TMP" "$ENV_FILE"
  ENV_TMP=""
  # A copy (no symlink support) must follow.
  if [ ! -L "$COMPOSE_ENV" ]; then
    cp "$ENV_FILE" "$COMPOSE_ENV"
  fi
}

# A .env written before the internal service token existed has none, and the
# audit service writes no event without it. Add one; the services that need it
# read it from .env like the other secrets.
if [ -z "$(env_get INTERNAL_SERVICE_TOKEN)" ]; then
  note "Adding INTERNAL_SERVICE_TOKEN to .env (the audit service needs it to accept events)"
  env_set INTERNAL_SERVICE_TOKEN "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi

# The same for the key that seals the recordings of privileged sessions.
if [ -z "$(env_get RECORDINGS_ENCRYPTION_KEY)" ]; then
  note "Adding RECORDINGS_ENCRYPTION_KEY to .env (it seals session recordings)"
  env_set RECORDINGS_ENCRYPTION_KEY "$(head -c 32 /dev/urandom | base64 | tr -d '\n')"
fi

# And for the database role that background jobs and host lookups use.
if [ -z "$(env_get OPENIDX_BYPASS_PASSWORD)" ]; then
  note "Adding OPENIDX_BYPASS_PASSWORD to .env (the database role of cross-organization work)"
  env_set OPENIDX_BYPASS_PASSWORD "$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi

# --- settings ----------------------------------------------------------------
console_port="${OPENIDX_CONSOLE_PORT:-$(env_get OPENIDX_CONSOLE_PORT)}"
console_port="${console_port:-3000}"
public_url="$url_arg"
[ -n "$public_url" ] || public_url="$(env_get OPENIDX_PUBLIC_URL)"
[ -n "$public_url" ] || public_url="http://localhost:$console_port"

# COMPOSE_PROFILES in .env is what compose itself reads, so plain
# `docker compose -f ... ps|logs|down` sees the same components this script
# started. Entries that are not lite components are left alone.
profiles=",$(env_get COMPOSE_PROFILES),"
for c in ${with[@]+"${with[@]}"}; do
  case "$profiles" in *",$c,"*) ;; *) profiles="$profiles$c," ;; esac
done
for c in ${without[@]+"${without[@]}"}; do
  profiles="${profiles//,$c,/,}"
done
profiles="$(printf '%s' "$profiles" | tr -s ',' | sed -e 's/^,//' -e 's/,$//')"
enabled() { case ",$profiles," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }

es_url=""; guac_url=""; ziti_enabled=false; tracing=false
enabled elasticsearch && es_url="http://elasticsearch:9200"
enabled guacamole && guac_url="http://guacamole:8080/guacamole"
enabled ziti && ziti_enabled=true
enabled observability && tracing=true

env_set OPENIDX_PUBLIC_URL "$public_url"
env_set COMPOSE_PROFILES "$profiles"
env_set OPENIDX_ELASTICSEARCH_URL "$es_url"
env_set OPENIDX_GUACAMOLE_URL "$guac_url"
env_set OPENIDX_ZITI_ENABLED "$ziti_enabled"
env_set OPENIDX_TRACING_ENABLED "$tracing"

# The values just written are the ones compose must use, whatever this shell
# happens to export.
export OPENIDX_PUBLIC_URL="$public_url" COMPOSE_PROFILES="$profiles"
export OPENIDX_ELASTICSEARCH_URL="$es_url" OPENIDX_GUACAMOLE_URL="$guac_url"
export OPENIDX_ZITI_ENABLED="$ziti_enabled" OPENIDX_TRACING_ENABLED="$tracing"

if ! compose config -q; then
  die "the compose file does not resolve with this .env (above). A .env from an older version may lack a variable; compare it with a fresh scripts/generate-secrets.sh output."
fi

# --- start -------------------------------------------------------------------
for c in ${without[@]+"${without[@]}"}; do
  core_services="$(COMPOSE_PROFILES='' compose config --services | sort)"
  profile_services="$(COMPOSE_PROFILES="$c" compose config --services | sort)"
  gone="$(comm -13 <(printf '%s\n' "$core_services") <(printf '%s\n' "$profile_services") | tr '\n' ' ')"
  if [ -n "${gone// /}" ]; then
    note "Removing $c: $gone"
    # shellcheck disable=SC2086 # one word per service
    COMPOSE_PROFILES="${profiles:+$profiles,}$c" compose rm -sf $gone
  fi
done

note "Starting the lite stack (components: ${profiles:-none}); the first run pulls the images"
if ! compose up -d --remove-orphans; then
  echo >&2
  echo "lite-up: docker compose up failed. If it could not pull an image, check that OPENIDX_VERSION" >&2
  echo "(default in $COMPOSE_FILE) names a published release." >&2
  compose ps -a >&2 || true
  exit 1
fi

wait_until_healthy
set_first_admin_password

# --- where to go -------------------------------------------------------------
cat <<EOF

OpenIDX lite is running.

  Console   $public_url
  Sign in   admin
$password_line

EOF
case "$public_url" in
  http://localhost:*|http://127.0.0.1:*)
    # The browser must keep typing this URL, so the tunnel's local end is the
    # URL's port and its far end is the console's published port.
    url_port="${public_url##*:}"
    cat <<EOF
  From another machine, tunnel the port and open the same URL there:
      ssh -L $url_port:localhost:$console_port <you>@<this-host>
  or let browsers use this host's address (it must be what they type):
      ./scripts/lite-up.sh --url http://<this-host>:$console_port

EOF
    ;;
esac
cat <<EOF
  Components: ${profiles:-none}. Add one with --with elasticsearch|guacamole|ziti|observability
  (each needs more memory; docs/GETTING-STARTED.md#lite-install).
  Status: docker compose ${COMPOSE_ARGS[*]} ps
  Stop:   docker compose ${COMPOSE_ARGS[*]} down      (add -v to delete the data too)
EOF
