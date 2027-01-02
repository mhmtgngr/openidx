#!/usr/bin/env bash
# Self-test for the in-cluster addresses the Helm chart writes by default. The
# chart names its Services <fullname>-<component> and the dependency charts name
# theirs from the release, so an address that spells any other name points at
# nothing: no token verifier can fetch the keys, no service reaches its
# database, and the access service cannot ask governance or write its audit
# events.
#
# Every address in a ConfigMap, a Secret, a container's env, a pooler config or
# an `nc -z` wait must name a Service the same render creates, unless its name
# is on the NOT_SERVICES list below. A component that is switched off is not
# rendered.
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
  --set secrets.encryptionKey=render-only-not-a-credential-32b
  --set config.oauthIssuer=https://auth.render-only.invalid
)

cat > "$WORK/check.py" <<'PYEOF'
import re, sys, yaml
from urllib.parse import urlsplit

path, wants = sys.argv[1], sys.argv[2:]
docs = [d for d in yaml.safe_load_all(open(path)) if d]
services = {d["metadata"]["name"] for d in docs if d["kind"] == "Service"}

# Hosts an address may name that are not Services of this chart.
NOT_SERVICES = {
    "localhost": "the pod itself: a probe or a sidecar in the same pod",
    "127.0.0.1": "the pod itself",
    "0.0.0.0": "a listen address, not a destination",
}

# DATABASE_URL_ISSUE and its two siblings are DSNs as well.
NAME = re.compile(r"(URL|ADDR|HOST|HOSTNAME|ENDPOINT)(_(ISSUE|ADMIN|EVENT))?$")
found = []

def walk(o):
    """(name, value) of every env entry and every ConfigMap or Secret key."""
    if isinstance(o, dict):
        if isinstance(o.get("name"), str) and isinstance(o.get("value"), str):
            found.append((o["name"], o["value"]))
        for k, v in o.items():
            if isinstance(v, str):
                found.append((str(k), v))
                for h in re.findall(r"nc -z ([A-Za-z0-9.-]+) ", v):
                    found.append(("WAIT_HOST", h))
                for h in re.findall(r'servers = \[\["([^"]+)"', v):
                    found.append(("POOLER_UPSTREAM_HOST", h))
            else:
                walk(v)
    elif isinstance(o, list):
        for v in o:
            if isinstance(v, str):
                for h in re.findall(r"nc -z ([A-Za-z0-9.-]+) ", v):
                    found.append(("WAIT_HOST", h))
            else:
                walk(v)

walk(docs)
bad, checked = [], set()
for name, value in found:
    # POSTGRESQL_LOG_HOSTNAME and its like are switches, not addresses.
    if not NAME.search(name) or value in ("", "true", "false"):
        continue
    host = urlsplit(value if "://" in value else "//" + value).hostname
    if not host or host in NOT_SERVICES:
        continue
    # A dotted name is somebody's DNS name, unless it is a cluster one.
    if "." in host:
        if not re.search(r"\.svc(\.cluster\.local)?$", host):
            continue
        # <service>.<namespace>.svc, or <pod>.<service>.<namespace>.svc.
        labels = host.split(".svc")[0].split(".")
        host = labels[-2] if len(labels) > 1 else labels[0]
    checked.add(name)
    if host not in services:
        bad.append(f"{name}={re.sub(r':[^:@/]*@', ':***@', value)}: no Service is named {host}")
assert not bad, "; ".join(sorted(set(bad)))
assert checked, "no in-cluster address was checked"

def values(key):
    return sorted({v for n, v in found if n == key})

# NAME=VALUE: every occurrence of NAME is VALUE. NAME~TEXT: every occurrence
# contains TEXT. !NAME: NAME is not rendered. -SUFFIX: no object, and no Ingress
# backend, is named *SUFFIX.
def names_in(o):
    if isinstance(o, dict):
        svc = o.get("service")
        if isinstance(svc, dict) and isinstance(svc.get("name"), str):
            yield svc["name"]
        for v in o.values():
            yield from names_in(v)
    elif isinstance(o, list):
        for v in o:
            yield from names_in(v)

# What an Ingress sends traffic to lets the Ingress controller in. A pod that a
# NetworkPolicy selects refuses what none of its rules names.
def of(kind):
    return [d for d in docs if d["kind"] == kind]

pods = [d["spec"]["template"] for k in ("Deployment", "StatefulSet") for d in of(k)]
backends = {(b["service"]["name"], b["service"]["port"].get("name") or b["service"]["port"].get("number"))
            for i in of("Ingress") for r in i["spec"]["rules"] for b in [p["backend"] for p in r["http"]["paths"]]}
CONTROLLER = {"app.kubernetes.io/name": "ingress-nginx"}
for name, port in sorted(backends, key=str):
    svc = next(d for d in of("Service") if d["metadata"]["name"] == name)["spec"]
    target = next(p.get("targetPort", p["port"]) for p in svc["ports"] if port in (p.get("name"), p["port"]))
    for pod in pods:
        labels = pod["metadata"]["labels"]
        if not svc["selector"].items() <= labels.items():
            continue
        numbers = {p["containerPort"] for c in pod["spec"]["containers"] for p in c.get("ports", [])
                   if target in (p.get("name"), p["containerPort"])}
        rules = [n["spec"] for n in of("NetworkPolicy")
                 if n["spec"]["podSelector"].get("matchLabels", {}).items() <= labels.items()
                 and "Ingress" in n["spec"]["policyTypes"]]
        assert not rules or any(
            peer.get("podSelector", {}).get("matchLabels") == CONTROLLER and p["port"] in numbers | {target}
            for spec in rules for rule in spec.get("ingress", [])
            for peer in rule.get("from", []) for p in rule.get("ports", [])
        ), f"an Ingress sends to {name}:{target}, which refuses the Ingress controller"

# One remote-support session stays on one pod on every host that serves it.
hosts = {i["metadata"]["name"].rsplit("openidx-", 1)[-1]: {r["host"] for r in i["spec"]["rules"]} for i in of("Ingress")}
if "remote-support" in hosts and "api" in hosts:
    missing = hosts["api"] - hosts["remote-support"]
    assert not missing, f"remote support is not routed by session on {sorted(missing)}"

for want in wants:
    if want.startswith("!"):
        assert not values(want[1:]), f"{want[1:]} is rendered: {values(want[1:])}"
    elif want.startswith("-"):
        kind, suffix = want[1:].split("/", 1)
        if kind == "backend":
            hit = sorted({n for n in names_in(docs) if n.endswith(suffix)})
        else:
            hit = [d["metadata"]["name"] for d in docs
                   if d["kind"] == kind and d["metadata"]["name"].endswith(suffix)]
        assert not hit, f"{kind} rendered: {hit}"
    else:
        key, op, text = re.match(r"([A-Za-z0-9_]+)([=~])(.*)$", want, re.S).groups()
        got = values(key)
        if op == "=":
            assert got == [text], f"{key} is {got}, want {text!r}"
        else:
            assert got and all(text in v for v in got), f"{key} is {got}, want {text!r} in it"
PYEOF

ok()  { echo "ok   - $1"; }
bad() { echo "FAIL - $1"; fails=$((fails + 1)); }

# expect_render <name> <release> "<check>;<check>..." [helm args...]
expect_render() {
  local name="$1" release="$2" checks="$3"
  shift 3
  local -a wants=()
  [ -n "$checks" ] && IFS=';' read -r -a wants <<<"$checks"
  if ! "$HELM" template "$release" "$CHART" "${BASE[@]}" "$@" > "$WORK/render.yaml" 2> "$WORK/err"; then
    bad "$name: the chart did not render: $(head -c 400 "$WORK/err")"
  elif python3 -I "$WORK/check.py" "$WORK/render.yaml" ${wants[@]+"${wants[@]}"} 2> "$WORK/err"; then
    ok "$name"
  else
    bad "$name: $(tail -n 1 "$WORK/err" | head -c 900)"
  fi
}

# Everything that writes an address: the pooler and its waits, the read
# replica, the relay and its broker, the verification tier and the PAM brokers.
EVERY=(
  --set config.rlsMode=local
  --set pgcat.enabled=true
  --set pgcat.password=render-only-not-a-credential
  --set pgcat.adminPassword=render-only-not-a-credential
  --set postgresql.architecture=replication
  --set database.bundledReadReplica=true
  --set redis.architecture=replication
  --set nats.enabled=true
  --set nats.consumerPassword=render-only-not-a-credential
  --set nats.relayPassword=render-only-not-a-credential
  --set eventRelay.enabled=true
  --set verifyService.enabled=true
  --set pamBroker.enabled=true
)
PLANES=(
  --set database.planeRoles.enabled=true
  --set database.planeRoles.password=render-only-not-a-credential
)

PATH_JWKS=/.well-known/jwks.json

# addresses <fullname> <postgres base> <redis base> <elasticsearch> [scheme]
addresses() {
  local f="$1" pg="$2" rd="$3" es="$4" s="${5:-https}"
  printf '%s;' "OAUTH_JWKS_URL=$s://$f-oauth-service:8006$PATH_JWKS" \
    "GOVERNANCE_URL=$s://$f-governance-service:8002" \
    "AUDIT_URL=$s://$f-audit-service:8004" \
    "ELASTICSEARCH_URL=http://$es:9200" \
    "REDIS_URL~@$rd-master:6379"
  printf '%s' "DATABASE_BYPASS_URL~@$pg:5432/"
}

expect_render "release openidx: the addresses name rendered Services" openidx \
  "$(addresses openidx openidx-postgresql openidx-redis openidx-elasticsearch)"
expect_render "another release name: the addresses follow it" acme-id \
  "$(addresses acme-id-openidx acme-id-postgresql acme-id-redis acme-id-elasticsearch)"
expect_render "fullnameOverride: the addresses follow it" openidx \
  "$(addresses idp openidx-postgresql openidx-redis openidx-elasticsearch)" --set fullnameOverride=idp
expect_render "dependency overrides are followed" acme-id \
  "$(addresses acme-id-openidx store acme-id-cache search)" \
  --set postgresql.fullnameOverride=store --set redis.nameOverride=cache \
  --set elasticsearch.fullnameOverride=search
for release in openidx acme-id; do
  full=openidx
  [ "$release" = openidx ] || full="$release-openidx"
  expect_render "$release with every part on" "$release" \
    "DATABASE_READ_URL~@$release-postgresql-read:5432/;PGHOST=$release-postgresql-primary;POSTGRESQL_HOSTNAME=$release-postgresql-primary" \
    "${EVERY[@]}"
  expect_render "$release with the plane roles" "$release" \
    "DATABASE_URL_ADMIN~@$release-postgresql:5432/" "${PLANES[@]}"
  expect_render "$release with every part on and fullnameOverride" "$release" \
    "PGHOST=$release-postgresql-primary;OAUTH_JWKS_URL=https://idp-oauth-service:8006$PATH_JWKS" \
    "${EVERY[@]}" --set fullnameOverride=idp
done
expect_render "moved Service ports are followed" acme-id \
  "OAUTH_JWKS_URL=https://acme-id-openidx-oauth-service:9443$PATH_JWKS;GOVERNANCE_URL=https://acme-id-openidx-governance-service:9002;AUDIT_URL=https://acme-id-openidx-audit-service:9004" \
  --set oauthService.service.port=9443 --set governanceService.service.port=9002 \
  --set auditService.service.port=9004
expect_render "without service TLS the addresses are http" openidx \
  "$(addresses openidx openidx-postgresql openidx-redis openidx-elasticsearch http)" \
  --set serviceTLS.enabled=false
expect_render "a development install has no service TLS unless asked" openidx \
  "$(addresses openidx openidx-postgresql openidx-redis openidx-elasticsearch http)" \
  --set global.environment=development
expect_render "service TLS with the operator's certificate" openidx \
  "$(addresses openidx openidx-postgresql openidx-redis openidx-elasticsearch)" \
  --set global.environment=development --set serviceTLS.enabled=true --set serviceTLS.certSecret=openidx-service-tls
expect_render "service TLS reaches the verification tier's address" openidx \
  "OAUTH_JWKS_URL=https://openidx-oauth-service:8006$PATH_JWKS" \
  --set serviceTLS.enabled=true --set serviceTLS.certSecret=openidx-service-tls \
  --set verifyService.enabled=true

expect_render "values-prod: the Ingress controller reaches every service behind it" openidx "" \
  -f "$CHART/values-prod.yaml" --set verifyService.enabled=true \
  --set edge.originVerify.value=render-only-not-a-credential

# The gateway's own defaults are localhost ports, the gateway pod itself.
expect_render "the gateway is given every service's address" acme-id \
  "IDENTITY_SERVICE_URL=https://acme-id-openidx-identity-service:8001;OAUTH_SERVICE_URL=https://acme-id-openidx-oauth-service:8006;GOVERNANCE_SERVICE_URL=https://acme-id-openidx-governance-service:8002;AUDIT_SERVICE_URL=https://acme-id-openidx-audit-service:8014;ADMIN_SERVICE_URL=https://acme-id-openidx-admin-api:8005"
expect_render "the gateway's identity address follows the plane split" openidx \
  "IDENTITY_SERVICE_URL=https://openidx-identity-admin:8001" --set identityService.planeSplit.enabled=true
expect_render "Sentinel mode: the services ask the Sentinels" acme-id \
  "REDIS_SENTINEL_ADDRESSES=acme-id-redis:26379;REDIS_URL~@acme-id-redis:6379;REDIS_SENTINEL_MASTER_NAME=other;REDIS_SENTINEL_PASSWORD=render-only-not-a-credential" \
  --set redis.architecture=replication --set redis.sentinel.enabled=true --set redis.sentinel.masterSet=other
expect_render "Sentinel off renders no Sentinel address" openidx "!REDIS_SENTINEL_ADDRESSES"

# The operator's own values win.
expect_render "explicit addresses win" acme-id \
  "OAUTH_JWKS_URL=https://auth.example.com$PATH_JWKS;GOVERNANCE_URL=https://governance.example.com;AUDIT_URL=https://audit.example.com;ELASTICSEARCH_URL=https://search.example.com:9200;POSTGRESQL_HOSTNAME=db.example.com;POOLER_UPSTREAM_HOST=db.example.com" \
  --set config.oauthJwksUrl="https://auth.example.com$PATH_JWKS" \
  --set config.governanceUrl=https://governance.example.com \
  --set config.auditUrl=https://audit.example.com \
  --set config.elasticsearchUrl=https://search.example.com:9200 \
  --set pamBroker.enabled=true --set pamBroker.db.hostname=db.example.com \
  --set config.rlsMode=local --set pgcat.enabled=true \
  --set pgcat.password=render-only-not-a-credential \
  --set pgcat.adminPassword=render-only-not-a-credential --set pgcat.postgresHost=db.example.com
expect_render "Elasticsearch off renders an empty address" openidx \
  "ELASTICSEARCH_URL=" --set elasticsearch.enabled=false
expect_render "Elasticsearch off keeps an explicit address" openidx \
  "ELASTICSEARCH_URL=https://search.example.com:9200" --set elasticsearch.enabled=false \
  --set config.elasticsearchUrl=https://search.example.com:9200

expect_render "Elasticsearch with its own TLS is reached over https" openidx \
  "ELASTICSEARCH_URL=https://openidx-elasticsearch:9200" \
  --set elasticsearch.security.enabled=true --set elasticsearch.security.elasticPassword=render-only-not-a-credential \
  --set elasticsearch.security.tls.autoGenerated=true --set elasticsearch.security.tls.restEncryption=true
expect_render "Elasticsearch without REST encryption stays on http" openidx \
  "ELASTICSEARCH_URL=http://openidx-elasticsearch:9200" \
  --set elasticsearch.security.enabled=true --set elasticsearch.security.elasticPassword=render-only-not-a-credential \
  --set elasticsearch.security.tls.autoGenerated=true --set elasticsearch.security.tls.restEncryption=false
expect_render "Elasticsearch with Kibana takes the shared name" acme-id \
  "ELASTICSEARCH_URL=http://acme-id-elasticsearch:9200" --set elasticsearch.global.kibanaEnabled=true

# A component that is off is not rendered, and nothing addresses it.
expect_render "the OAuth service off renders none of it" openidx \
  "OAUTH_JWKS_URL=https://auth.example.com$PATH_JWKS;-Deployment/-oauth-service;-Service/-oauth-service;-PodDisruptionBudget/-oauth-service;-HorizontalPodAutoscaler/-oauth-service;-NetworkPolicy/-oauth-service-allow;-backend/-oauth-service" \
  --set oauthService.enabled=false --set config.oauthJwksUrl="https://auth.example.com$PATH_JWKS" \
  --set networkPolicy.enabled=true --set verifyService.enabled=true \
  --set verifyService.jwksUrl="https://auth.example.com$PATH_JWKS"
expect_render "governance and audit off: no address for them" openidx \
  "!GOVERNANCE_URL;!AUDIT_URL" \
  --set governanceService.enabled=false --set auditService.enabled=false
expect_render "services that are off have no Ingress backend and no gateway address" openidx \
  "-backend/-identity-service;-backend/-governance-service;-backend/-provisioning-service;-backend/-audit-service;-backend/-admin-api;!IDENTITY_SERVICE_URL;!GOVERNANCE_SERVICE_URL;!AUDIT_SERVICE_URL;!ADMIN_SERVICE_URL" \
  --set ingress.enabled=true --set identityService.enabled=false --set governanceService.enabled=false \
  --set provisioningService.enabled=false --set auditService.enabled=false --set adminApi.enabled=false
expect_render "accessService.ziti.enabled=false stays false" openidx \
  "ZITI_ENABLED=false" --set accessService.ziti.enabled=false
expect_render "accessService.ziti.enabled defaults to false" openidx "ZITI_ENABLED=false"
expect_render "accessService.ziti.enabled can be turned on" openidx "ZITI_ENABLED=true" --set accessService.ziti.enabled=true
expect_render "pdb.enabled=false renders no budget" openidx \
  "-PodDisruptionBudget/-oauth-service" --set oauthService.pdb.enabled=false

# sendResolved <value>: what each receiver renders.
ALERTS=(--set monitoring.alerting.enabled=true --set monitoring.alerting.criticalReceiver=pager)
for r in webhook slack email criticalWebhook pagerduty; do
  ALERTS+=(--set "monitoring.alerting.$r.enabled=true")
done
resolved() {
  local name="$1" want="$2" value="$3" got r
  local -a args=("${ALERTS[@]}")
  if [ -n "$value" ]; then
    for r in webhook slack email criticalWebhook pagerduty; do
      args+=(--set "monitoring.alerting.$r.sendResolved=$value")
    done
  fi
  got=$("$HELM" template openidx "$CHART" "${BASE[@]}" "${args[@]}" \
    --show-only templates/alertmanager-config.yaml 2> "$WORK/err" |
    grep -o 'sendResolved: [a-z]*' | sort | uniq -c | tr -s ' ')
  if [ "$got" = " 5 sendResolved: $want" ]; then
    ok "$name"
  else
    bad "$name: got '$got' $(head -c 300 "$WORK/err")"
  fi
}
resolved "sendResolved=false stays false" false false
resolved "sendResolved=true is true" true true

if "$HELM" template openidx "$CHART" "${BASE[@]}" --set oauthService.enabled=false > /dev/null 2> "$WORK/err"; then
  bad "the OAuth service off and no config.oauthJwksUrl is refused: it rendered"
elif grep -qF "config.oauthJwksUrl is required when oauthService.enabled=false" "$WORK/err"; then
  ok "the OAuth service off and no config.oauthJwksUrl is refused"
else
  bad "the OAuth service off and no config.oauthJwksUrl is refused: wrong error: $(head -c 400 "$WORK/err")"
fi
# The refusal speaks of the address the chart does not derive, not of the install
# having no OAuth service: the operator may run one elsewhere.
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
