#!/usr/bin/env bash
# Self-test for what the Helm chart tells the access service about the install:
# PUBLISH_PLATFORM_HOSTS names every Service the chart renders, so none of them
# can be published as an application; and every setting the documents tell an
# operator to set reaches the access service.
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
  --set secrets.internalServiceToken=render-only-internal-token
  --set secrets.appPassword=render-only-app-password
  --set secrets.bypassPassword=render-only-bypass-password
  --set secrets.postgresPassword=render-only-not-a-credential
  --set secrets.redisPassword=render-only-not-a-credential
  --set secrets.encryptionKey=render-only-not-a-credential32b
  --set config.oauthIssuer=https://auth.render-only.invalid
)
# Application hosts add the access-service-apps Service.
AH=(
  --set ingress.appHosts.enabled=true
  --set ingress.appHosts.domain=apps.example.test
  --set ingress.appHosts.tlsSecretName=apps-example-test-tls
  --set accessService.ziti.identitySecret=openidx-ziti-identity
)
# Every switch that adds a Service.
ALL=(
  "${AH[@]}"
  --set identityService.planeSplit.enabled=true
  --set pamBroker.enabled=true
  --set zitiFabric.enabled=true
  --set nats.enabled=true
  --set eventRelay.enabled=true
  --set verifyService.enabled=true
  --set config.rlsMode=local
  --set pgcat.enabled=true
  --set pgcat.password=render-only-app-password
  --set pgcat.adminPassword=render-only-not-a-credential
  --set nats.consumerPassword=render-only-not-a-credential
  --set nats.relayPassword=render-only-not-a-credential
  --set elasticsearch.enabled=true
  --set postgresql.architecture=replication
  --set redis.architecture=replication
  --set postgresql.metrics.enabled=true
  --set redis.metrics.enabled=true
)

cat > "$WORK/check.py" <<'PYEOF'
import sys, yaml

case, path = sys.argv[1], sys.argv[2]
docs = [d for d in yaml.safe_load_all(open(path)) if d]

def of(kind):
    return [d for d in docs if d["kind"] == kind]

def access_env():
    """What the access-service container is given, from env and envFrom."""
    dep = next(d for d in of("Deployment") if d["metadata"]["name"].endswith("-access-service"))
    c = dep["spec"]["template"]["spec"]["containers"][0]
    maps = {d["metadata"]["name"]: d.get("data") or {} for d in of("ConfigMap")}
    env = {}
    for src in c.get("envFrom", []):
        ref = src.get("configMapRef")
        if ref:
            env.update(maps.get(ref["name"], {}))
    for e in c.get("env", []):
        ref = (e.get("valueFrom") or {}).get("configMapKeyRef")
        env[e["name"]] = maps.get(ref["name"], {}).get(ref["key"]) if ref else e.get("value")
    return env

def hosts():
    return [h for h in (access_env().get("PUBLISH_PLATFORM_HOSTS") or "").split(",") if h]

if case == "every-service":
    services = sorted(d["metadata"]["name"] for d in of("Service"))
    assert len(services) > 10, services
    if any(d["metadata"]["name"].endswith("-apps") for d in of("Ingress")):
        assert any(s.endswith("-access-service-apps") for s in services), services
    missing = [s for s in services if s not in hosts()]
    assert not missing, f"Services not in PUBLISH_PLATFORM_HOSTS: {missing}"
elif case == "extra":
    for h in ("vault.example.test", "10.20.0.7"):
        assert h in hosts(), (h, hosts())
elif case == "settings":
    env = access_env()
    for k in ("CSRF_TRUSTED_DOMAIN", "BROWZER_ENABLED", "ACCESS_REQUEST_BARRIER",
              "ACCESS_ASSIGNMENT_ENFORCE", "ACCESS_APPS_DOMAIN", "OIDX_TRUSTED_PROXIES",
              "PUBLISH_PLATFORM_HOSTS"):
        assert k in env, f"the access service is not given {k}"
elif case == "defaults":
    env = access_env()
    assert env["CSRF_TRUSTED_DOMAIN"] == "" and env["BROWZER_ENABLED"] == "false", env
    assert env["ACCESS_REQUEST_BARRIER"] == "observe", env
elif case == "overrides":
    env = access_env()
    assert env["CSRF_TRUSTED_DOMAIN"] == "idp.example.test", env["CSRF_TRUSTED_DOMAIN"]
    assert env["BROWZER_ENABLED"] == "true", env["BROWZER_ENABLED"]
else:
    raise SystemExit(f"unknown case {case}")
PYEOF

ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails+1)); }

# expect_render <label> <case> <release> [--set ...]
expect_render() {
  local label="$1" case="$2" release="$3"; shift 3
  local out="$WORK/$case-$RANDOM.yaml"
  if ! "$HELM" template "$release" "$CHART" "${BASE[@]}" "$@" > "$out" 2> "$out.err"; then
    bad "$label: render failed: $(head -c 600 "$out.err")"; return
  fi
  if python3 -I "$WORK/check.py" "$case" "$out" 2> "$out.check"; then
    ok "$label"
  else
    bad "$label: $(tail -n 1 "$out.check")"
  fi
}

expect_render "a default install names each of its Services" every-service openidx
expect_render "with every part on, each Service is named" every-service openidx "${ALL[@]}"
# The dependency charts name their Services after the release, this chart after
# its full name; the two differ for a release not named openidx.
expect_render "a release with another name names each of its Services" every-service prod "${ALL[@]}"
expect_render "a fullname override is followed" every-service prod "${ALL[@]}" --set fullnameOverride=idp
expect_render "dependency overrides are followed" every-service prod "${ALL[@]}" \
  --set postgresql.fullnameOverride=store --set redis.nameOverride=cache
expect_render "the operator's own hosts are added" extra openidx \
  --set 'config.publishPlatformHostsExtra={vault.example.test,10.20.0.7}'
expect_render "the access service is given every documented setting" settings openidx "${AH[@]}"
expect_render "the new settings default to the code's defaults" defaults openidx
expect_render "the new settings can be set" overrides openidx \
  --set config.csrfTrustedDomain=idp.example.test --set config.browzerEnabled=true

if [ "$fails" -gt 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "all platform-host chart checks passed"
