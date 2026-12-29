# shellcheck shell=bash
# What the smoke scripts need around scripts/published-app-smoke.sh: a
# certificate for the application hosts and, for the Compose installs, the demo
# application.

SMOKE_UPSTREAM_NAME="openidx-smoke-upstream"
SMOKE_UPSTREAM_CONF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/smoke-upstream.conf"

# smoke_app_cert DIR DOMAIN -> DIR/fullchain.pem and DIR/privkey.pem for
# *.DOMAIN, self-signed. The key is world-readable: the console's nginx runs as
# another user, and the install it serves is thrown away.
smoke_app_cert() {
  mkdir -p "$1"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$2" -addext "subjectAltName=DNS:*.$2" \
    -keyout "$1/privkey.pem" -out "$1/fullchain.pem" 2>/dev/null
  chmod 644 "$1/privkey.pem" "$1/fullchain.pem"
}

# smoke_upstream_start ACCESS_CONTAINER CONSOLE_CONTAINER: run the demo
# application from the console's image on the access service's network, where
# it answers as http://openidx-smoke-upstream:8080.
smoke_upstream_start() {
  local network image
  network="$(docker inspect -f '{{range $name, $net := .NetworkSettings.Networks}}{{$name}}{{"\n"}}{{end}}' "$1" | head -n 1)"
  image="$(docker inspect -f '{{.Config.Image}}' "$2")"
  docker run -d --name "$SMOKE_UPSTREAM_NAME" --network "$network" \
    -v "$SMOKE_UPSTREAM_CONF:/etc/nginx/conf.d/default.conf:ro" "$image" >/dev/null
  for _ in $(seq 30); do
    docker exec "$SMOKE_UPSTREAM_NAME" wget -q -O /dev/null http://127.0.0.1:8080/ 2>/dev/null && return 0
    sleep 1
  done
  docker logs --tail 20 "$SMOKE_UPSTREAM_NAME" >&2 || true
  return 1
}

smoke_upstream_stop() { docker rm -f "$SMOKE_UPSTREAM_NAME" >/dev/null 2>&1 || true; }
