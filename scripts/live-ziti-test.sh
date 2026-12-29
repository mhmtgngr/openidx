#!/usr/bin/env bash
# Starts a real OpenZiti controller and router at the version the compose files
# pin and runs TestLiveOpenZiti against them: a service made by this code, a
# device enrolled by the agent's code, a dial, the grant removed, the dial
# refused. Needs Go, curl and a PostgreSQL in TEST_POSTGRES_DSN.
#
# ZITI_BIN names a ziti binary to use instead of downloading the release.
set -euo pipefail

ZITI_VERSION=1.6.12
ZITI_SHA256=76b5737df55055c09321ad4014bcb0d3cc1cf3df6fa55d938814d8adab4ed73a # ziti-linux-amd64 tar.gz

root="$(cd "$(dirname "$0")/.." && pwd)"
pinned="$(sed -n 's|.*openziti/ziti-controller:${ZITI_VERSION:-\([0-9.]*\)}.*|\1|p' \
  "$root/deployments/docker/docker-compose.yml" | sort -u)"
if [ "$pinned" != "$ZITI_VERSION" ]; then
  echo "live-ziti-test: docker-compose.yml pins '$pinned', this script '$ZITI_VERSION'; move both, and the checksum" >&2
  exit 1
fi
: "${TEST_POSTGRES_DSN:?set TEST_POSTGRES_DSN to a scratch database}"

work="$(mktemp -d)"
qs=""
cleanup() {
  if [ -n "$qs" ]; then
    kill "$qs" 2>/dev/null || true
    wait "$qs" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

ziti="${ZITI_BIN:-}"
if [ -z "$ziti" ]; then
  curl -fsSL --retry 3 -o "$work/ziti.tar.gz" \
    "https://github.com/openziti/ziti/releases/download/v$ZITI_VERSION/ziti-linux-amd64-$ZITI_VERSION.tar.gz"
  echo "$ZITI_SHA256  $work/ziti.tar.gz" | sha256sum -c -
  mkdir "$work/bin"
  tar -xzf "$work/ziti.tar.gz" -C "$work/bin" ziti
  ziti="$work/bin/ziti"
fi
"$ziti" --version

ctrl_port="${ZITI_LIVE_CTRL_PORT:-16280}"
router_port="${ZITI_LIVE_ROUTER_PORT:-16022}"
password="live-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
"$ziti" edge quickstart --home "$work/quickstart" \
  --ctrl-address localhost --ctrl-port "$ctrl_port" \
  --router-address localhost --router-port "$router_port" \
  -p "$password" >"$work/quickstart.log" 2>&1 &
qs=$!

ca="$work/quickstart/pki/root-ca/certs/root-ca.cert"
for _ in $(seq 1 90); do
  # Ready when the router's port answers, which quickstart opens last.
  if [ -f "$ca" ] && (exec 3<>"/dev/tcp/127.0.0.1/$router_port") 2>/dev/null; then
    ready=1
    break
  fi
  kill -0 "$qs" 2>/dev/null || break
  sleep 1
done
if [ "${ready:-}" != 1 ]; then
  echo "live-ziti-test: the controller and router did not start" >&2
  tail -n 40 "$work/quickstart.log" >&2
  exit 1
fi

cd "$root"
OPENIDX_LIVE_ZITI_CTRL="https://localhost:$ctrl_port" \
  OPENIDX_LIVE_ZITI_USER=admin OPENIDX_LIVE_ZITI_PASSWORD="$password" OPENIDX_LIVE_ZITI_CA="$ca" \
  go test -count=1 -v -timeout 10m -run '^TestLiveOpenZiti$' ./internal/access | tee "$work/test.log" |
  grep -E '^(=== RUN|--- |\s+[a-z_]+_test\.go|PASS|FAIL|ok)' || {
  tail -n 80 "$work/test.log" >&2
  exit 1
}
# A skipped test also exits 0, so the pass is read.
grep -q -- '^--- PASS: TestLiveOpenZiti' "$work/test.log" || {
  echo "live-ziti-test: TestLiveOpenZiti did not pass" >&2
  tail -n 80 "$work/test.log" >&2
  exit 1
}
