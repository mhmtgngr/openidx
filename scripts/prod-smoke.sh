#!/usr/bin/env bash
# prod-smoke.sh — start the production Compose install with OPA enforcing, on a
# machine that is thrown away, and check who may do what in it.
#
# Usage: scripts/prod-smoke.sh
#
# It runs scripts/prod-up.sh as the guide has it, signs in through the edge,
# checks that administrative writes wait for a second factor, enrols one, and runs
# an administrator's and an end user's journeys, and publishes an application on
# an apps domain (scripts/published-app-smoke.sh). Then it stops OPA to show
# that OPA is what decides, and runs prod-up.sh again.
#
# It refuses to run where an install already exists. It leaves its own running.
# Images: compose builds what is missing. scripts/lite-ci-images.sh builds the
# same ones faster; `docker tag` them as docker-<service>.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

HOST="${PROD_SMOKE_DOMAIN:-openidx.test}"
URL="https://$HOST"
WORK="$(mktemp -d)"
# shellcheck source=scripts/lib/smoke-app.sh
. scripts/lib/smoke-app.sh
trap 'rm -rf "$WORK"; smoke_upstream_stop' EXIT
say() { printf '\n== %s\n' "$*"; }
die() { echo "prod-smoke: $*" >&2; exit 1; }

[ ! -e deployments/docker/.env ] && [ ! -e deployments/docker/data ] ||
  die "deployments/docker holds an install (.env or data); this is for a clean checkout"

export ENABLE_OPA_AUTHZ=true OPA_AUTHZ_MODE=enforce
# Only the address the checks below use. Some hosted CI machines run a proxy of
# their own on 127.0.0.2:443, and then the edge cannot have every address.
export EDGE_BIND_ADDRESS="${EDGE_BIND_ADDRESS:-127.0.0.1}"
export OPENIDX_ADMIN_PASSWORD_FILE="$WORK/password" ADMIN_TOKEN_FILE="$WORK/token"

# Application hosts, as README.PRODUCTION.md has them: a wildcard certificate
# and the apps domain, before the install starts.
export ACCESS_APPS_DOMAIN="apps.$HOST" OPENIDX_APPS_TLS_DIR="$WORK/apps-tls"
smoke_app_cert "$OPENIDX_APPS_TLS_DIR" "$ACCESS_APPS_DOMAIN"

say "first run"
start=$SECONDS
./scripts/prod-up.sh --domain "$HOST"
echo "prod-up.sh took $((SECONDS - start))s"

# The install's own CA, and its name on this machine: nothing skips verification.
mkdir "$WORK/curl"
docker exec openidx-nginx-proxy cat /internal-tls/trust/ca.crt > "$WORK/ca.crt"
printf 'noproxy = "*"\nresolve = "%s:443:127.0.0.1"\ncacert = "%s"\n' "$HOST" "$WORK/ca.crt" > "$WORK/curl/.curlrc"
export CURL_HOME="$WORK/curl"

answer() { # answer METHOD PATH -> "<status> <body>"
  curl -s --max-time 20 -w '%{stderr}%{http_code}' -X "$1" -H "Authorization: Bearer $(cat "$ADMIN_TOKEN_FILE")" \
    -H 'Content-Type: application/json' ${3:+--data "$3"} "$URL$2" 2> "$WORK/status" > "$WORK/body" || true
  echo "$(cat "$WORK/status") $(head -c 300 "$WORK/body")"
}

say "sign in"
LITE_SMOKE_CONTAINERS=0 LITE_SMOKE_TOKEN_OUT="$ADMIN_TOKEN_FILE" bash scripts/lite-smoke.sh "$URL"

say "administrative writes wait for a second factor"
app='{"name":"Smoke test","type":"web","protocol":"openid-connect","redirect_uris":["https://app.example.com/callback"]}'
got="$(answer POST /api/v1/applications "$app")"
[[ "$got" == 403*step_up_required* ]] || die "the password alone was enough: $got"
while read -r method path; do
  refused="$(answer "$method" "$path" '{}')"
  [[ "$refused" == 403*step_up_required* ]] || die "the password alone was enough for $method $path: $refused"
done <<'WRITES'
POST /api/v1/identity/users
POST /api/v1/identity/groups
POST /api/v1/governance/policies
POST /api/v1/provisioning/rules
WRITES
echo "  PASS refused with the password alone"
bash scripts/admin-second-factor.sh "$URL"
got="$(answer POST /api/v1/applications "$app")"
[[ "$got" == 201* ]] || die "still not let through with the second factor: $got"
got="$(answer DELETE "/api/v1/applications/$(jq -r .id "$WORK/body")")"
[[ "$got" == 20* ]] || die "the application cannot be removed: $got"
echo "  PASS let through with the second factor"

say "journeys with OPA enforcing"
bash scripts/end-user-smoke.sh "$URL"

say "a published application"
smoke_upstream_start openidx-access-service openidx-admin-console
APP_SMOKE_DOMAIN="$ACCESS_APPS_DOMAIN" APP_SMOKE_CACERT="$OPENIDX_APPS_TLS_DIR/fullchain.pem" \
  APP_SMOKE_CONNECT="$EDGE_BIND_ADDRESS:443" APP_SMOKE_UPSTREAM="http://$SMOKE_UPSTREAM_NAME:8080" \
  bash scripts/published-app-smoke.sh "$URL"

# The refusals above could be the services' own. An administrator, whom they
# would let through, is refused while OPA is away and served when it is back.
say "OPA is what decides"
paths="/api/v1/governance/policies /api/v1/provisioning/rules /api/v1/applications"
for path in $paths; do
  got="$(answer GET "$path")"
  [[ "$got" == 200* ]] || die "GET $path with OPA running: $got"
done
docker stop openidx-opa >/dev/null
sleep 6 # the services keep an answer of OPA for 5 seconds
for path in $paths; do
  got="$(answer GET "$path")"
  [[ "$got" == 403*"authorization service unavailable"* ]] || die "GET $path was not refused without OPA: $got"
  echo "  PASS $path is refused while OPA is stopped"
done
docker start openidx-opa >/dev/null
for path in $paths; do
  for _ in $(seq 30); do
    got="$(answer GET "$path")"
    [[ "$got" == 200* ]] && break
    sleep 1
  done
  [[ "$got" == 200* ]] || die "GET $path after OPA came back: $got"
done
echo "  PASS served again when OPA is back"

say "a second run keeps the secrets and the password"
sha256sum deployments/docker/.env "$OPENIDX_ADMIN_PASSWORD_FILE" > "$WORK/before"
./scripts/prod-up.sh | tee "$WORK/second.log"
sha256sum -c --quiet "$WORK/before"
grep -q 'the one set on an earlier run' "$WORK/second.log"
got="$(answer GET /api/v1/applications)"
[[ "$got" == 200* ]] || die "the administrator's session did not survive: $got"

say "ports"
open="$(docker ps --filter label=com.docker.compose.project=docker --format '{{.Names}} {{.Ports}}' |
  grep -E '(0\.0\.0\.0|\[::\]):' | grep -v '^openidx-nginx-proxy ' || true)"
[ -z "$open" ] || die "published beyond the edge: $open"
echo "  PASS only the edge is published"
echo; echo "prod-smoke: all passed"
