#!/usr/bin/env bash
# Self-test for the in-cluster addresses the Helm chart writes by default. The
# chart names its Services <fullname>-<component>, so an address that spells a
# short name (http://oauth-service:8006) points at nothing: no token verifier
# can fetch the keys, and the access service, which takes its token-exchange
# address from OAUTH_JWKS_URL, cannot complete a sign-in.
#
# Every *_URL, *_ADDR and *_ENDPOINT whose host is a single label (an
# in-cluster short name) must name a Service the same render creates.
#
# Rendering only: no cluster, no registry. Needs helm and python3 with PyYAML.
set -uo pipefail
cd "$(dirname "$0")/.."

HELM="${HELM:-helm}"
CHART="deployments/kubernetes/helm/openidx"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
fails=0

BASE=(
  --set secrets.postgresPassword=render-only-not-a-credential
  --set secrets.redisPassword=render-only-not-a-credential
  --set secrets.encryptionKey=render-only-not-a-credential32b
  --set config.oauthIssuer=https://auth.render-only.invalid
)

cat > "$WORK/check.py" <<'PYEOF'
import re, sys, yaml
from urllib.parse import urlsplit

path, want_jwks = sys.argv[1], sys.argv[2]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
services = {d["metadata"]["name"] for d in docs if d["kind"] == "Service"}

# Known and not fixed here. The bundled dependencies are subcharts that name
# their Services from the release name, not from <fullname>: DATABASE_URL and
# REDIS_URL miss them when the release name does not contain "openidx", and
# config.elasticsearchUrl spells a short name no Service has.
DEPENDENCY = re.compile(r"-(postgresql|redis-master)$")
KNOWN = {("ELASTICSEARCH_URL", "http://elasticsearch:9200")}

NAME = re.compile(r"_(URL|ADDR|ENDPOINT)$")
found = []

def walk(o):
    if isinstance(o, dict):
        if isinstance(o.get("name"), str) and isinstance(o.get("value"), str):
            found.append((o["name"], o["value"]))
        for k, v in o.items():
            if isinstance(v, str):
                found.append((str(k), v))
            else:
                walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)

walk(docs)
checked, bad = 0, []
for name, value in found:
    if not NAME.search(name) or (name, value) in KNOWN:
        continue
    host = urlsplit(value if "://" in value else "//" + value).hostname
    if not host or host == "localhost" or "." in host or ":" in host:
        continue
    if host not in services and DEPENDENCY.search(host):
        continue
    checked += 1
    if host not in services:
        bad.append(f"{name}={value}: no Service is named {host}")
assert not bad, "; ".join(sorted(set(bad)))

jwks = [d["data"]["OAUTH_JWKS_URL"] for d in docs
        if d["kind"] == "ConfigMap" and "OAUTH_JWKS_URL" in d.get("data", {})]
assert jwks == [want_jwks], f"OAUTH_JWKS_URL is {jwks}, want {want_jwks}"
assert checked, "no in-cluster address was checked"
PYEOF

ok()  { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fails=$((fails + 1)); }

# expect_addresses <name> <release> <expected OAUTH_JWKS_URL> [helm args...]
expect_addresses() {
  local name="$1" release="$2" want="$3"
  shift 3
  if ! "$HELM" template "$release" "$CHART" "${BASE[@]}" "$@" > "$WORK/render.yaml" 2> "$WORK/err"; then
    bad "$name: the chart did not render: $(head -c 400 "$WORK/err")"
  elif python3 -I "$WORK/check.py" "$WORK/render.yaml" "$want" 2> "$WORK/err"; then
    ok "$name"
  else
    bad "$name: $(tail -n 1 "$WORK/err")"
  fi
}

PATH_JWKS=/.well-known/jwks.json

expect_addresses "release openidx: the addresses name rendered Services" \
  openidx "http://openidx-oauth-service:8006$PATH_JWKS"
expect_addresses "another release name: the addresses follow it" \
  acme-id "http://acme-id-openidx-oauth-service:8006$PATH_JWKS"
expect_addresses "fullnameOverride: the addresses follow it" \
  openidx "http://idp-oauth-service:8006$PATH_JWKS" --set fullnameOverride=idp
expect_addresses "a moved OAuth Service port is followed" \
  acme-id "http://acme-id-openidx-oauth-service:9443$PATH_JWKS" --set oauthService.service.port=9443
expect_addresses "service TLS makes the address https" \
  openidx "https://openidx-oauth-service:8006$PATH_JWKS" \
  --set serviceTLS.enabled=true --set serviceTLS.certSecret=openidx-service-tls
expect_addresses "an explicit config.oauthJwksUrl wins" \
  openidx "https://auth.example.com$PATH_JWKS" \
  --set config.oauthJwksUrl="https://auth.example.com$PATH_JWKS"
expect_addresses "with the OAuth service off, an explicit value renders" \
  openidx "https://auth.example.com$PATH_JWKS" \
  --set oauthService.enabled=false --set config.oauthJwksUrl="https://auth.example.com$PATH_JWKS"

if "$HELM" template openidx "$CHART" "${BASE[@]}" --set oauthService.enabled=false > /dev/null 2> "$WORK/err"; then
  bad "the OAuth service off and no config.oauthJwksUrl is refused: it rendered"
elif grep -qF "config.oauthJwksUrl is required when oauthService.enabled=false" "$WORK/err"; then
  ok "the OAuth service off and no config.oauthJwksUrl is refused"
else
  bad "the OAuth service off and no config.oauthJwksUrl is refused: wrong error: $(head -c 400 "$WORK/err")"
fi
# The chart renders its OAuth Service even with oauthService.enabled=false, so
# the refusal must not tell the operator that there is none.
if grep -qF "does not derive it from its own OAuth Service" "$WORK/err" &&
  ! grep -qF "has no OAuth Service" "$WORK/err"; then
  ok "the refusal does not claim the chart deploys no OAuth Service"
else
  bad "the refusal does not claim the chart deploys no OAuth Service: $(head -c 400 "$WORK/err")"
fi

if [ "$fails" -gt 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "all chart service-address checks passed"
