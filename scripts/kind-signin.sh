#!/usr/bin/env bash
# Installs the chart on a kind cluster the way a small production install is
# made (values-small.yaml, APP_ENV=production, one host name) with the services
# built from this tree, then signs in through the ingress and calls every
# service (scripts/lite-smoke.sh), and publishes an application on an apps
# domain (scripts/published-app-smoke.sh). Rendering cannot show a service that exits on
# its first line, a certificate a caller does not trust, or a route the console
# needs and the Ingress lacks.
#
#   scripts/kind-signin.sh [cluster name]     default: openidx-signin
#
# IMAGES_LOADED=1 skips the build, for a cluster that already holds
# openidx.local/signin/<service>:this-tree.
#
# The cluster must exist, with nothing in the namespace. Requires docker, kind,
# kubectl, helm, go, openssl and what lite-smoke.sh requires.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

CLUSTER="${1:-openidx-signin}"
CHART=deployments/kubernetes/helm/openidx
NS=openidx
HOST=openidx.test
REGISTRY=openidx.local/signin
TAG=this-tree
INGRESS_NGINX="${INGRESS_NGINX:-controller-v1.11.5}"
SERVICES="identity-service governance-service provisioning-service audit-service admin-api oauth-service gateway-service access-service"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
say() { echo "== $*"; }
APPS_DOMAIN="apps.$HOST"
# shellcheck source=scripts/lib/smoke-app.sh
. scripts/lib/smoke-app.sh

if [ -z "${IMAGES_LOADED:-}" ]; then
say "build the services"
mkdir -p "$WORK/bin"
packages=()
for s in $SERVICES; do packages+=("./cmd/$s"); done
CGO_ENABLED=0 go build -ldflags '-s -w' -o "$WORK/bin/" "${packages[@]}"
images=()
for s in $SERVICES; do
  # The binary on the service images' base. Those images are built and scanned
  # by the Docker workflow; building all eight here would take half an hour.
  docker build -q -t "$REGISTRY/$s:$TAG" -f - "$WORK/bin" >/dev/null <<EOF
FROM alpine:3.24
RUN apk add --no-cache ca-certificates tzdata
COPY $s /app/service
USER 1000
ENTRYPOINT ["/app/service"]
EOF
  images+=("$REGISTRY/$s:$TAG")
done
docker build -q -t "$REGISTRY/tools:$TAG" -f deployments/docker/Dockerfile.tools . >/dev/null
docker build -q -t "$REGISTRY/admin-console:$TAG" --target production -f deployments/docker/Dockerfile.admin-console . >/dev/null
images+=("$REGISTRY/tools:$TAG" "$REGISTRY/admin-console:$TAG")
kind load docker-image --name "$CLUSTER" "${images[@]}"
fi

say "ingress controller"
bash scripts/ci-retry.sh 3 5 -- kubectl apply -f "https://raw.githubusercontent.com/kubernetes/ingress-nginx/$INGRESS_NGINX/deploy/static/provider/kind/deploy.yaml" >/dev/null
kubectl label node --all ingress-ready=true --overwrite >/dev/null
# The application-host Ingress uses snippets, which the controller refuses by
# default (values.yaml, ingress.appHosts).
kubectl -n ingress-nginx patch configmap ingress-nginx-controller --type merge \
  -p '{"data":{"allow-snippet-annotations":"true"}}' >/dev/null
kubectl -n ingress-nginx rollout status deploy/ingress-nginx-controller --timeout=240s

say "install"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" \
  -keyout "$WORK/edge.key" -out "$WORK/edge.crt" 2>/dev/null
kubectl create namespace "$NS"
kubectl -n "$NS" create secret tls openidx-edge --cert="$WORK/edge.crt" --key="$WORK/edge.key"
smoke_app_cert "$WORK/apps-tls" "$APPS_DOMAIN"
kubectl -n "$NS" create secret tls openidx-apps --cert="$WORK/apps-tls/fullchain.pem" --key="$WORK/apps-tls/privkey.pem"
cat > "$WORK/values.yaml" <<EOF
global:
  openidxRegistry: $REGISTRY
secrets:
  postgresPassword: $(openssl rand -hex 16)
  redisPassword: $(openssl rand -hex 16)
  encryptionKey: $(openssl rand -hex 16)
config:
  oauthIssuer: https://$HOST
  # A fresh install only observes; enforced here: these journeys are what shows that the policy lets
  # people work and refuses what it should (#980).
  opaAuthz: enforce
  trustedProxies: $(kubectl get nodes -o jsonpath='{.items[0].spec.podCIDR}')
ingress:
  hosts:
    - host: $HOST
  tls:
    - secretName: openidx-edge
      hosts: [$HOST]
  appHosts:
    enabled: true
    domain: $APPS_DOMAIN
    tlsSecretName: openidx-apps
adminConsole:
  ingress:
    enabled: true
    hosts:
      - host: $HOST
        paths:
          - path: /
            pathType: Prefix
    tls:
      - secretName: openidx-edge
        hosts: [$HOST]
migrations:
  image: {tag: $TAG}
EOF
python3 - "$WORK/values.yaml" "$TAG" <<'EOF'
import sys
keys = "identityService governanceService provisioningService auditService adminApi oauthService gatewayService accessService".split()
with open(sys.argv[1], "a") as f:
    for k in keys:
        f.write(f"{k}:\n  image: {{tag: {sys.argv[2]}}}\n")
EOF
helm install openidx "$CHART" -n "$NS" -f "$CHART/values-small.yaml" -f "$WORK/values.yaml" \
  --set adminConsole.image.tag="$TAG" --timeout 10m >/dev/null

say "wait for every pod"
if ! kubectl -n "$NS" wait --for=condition=Available deploy --all --timeout=420s; then
  kubectl -n "$NS" get pods
  for d in $SERVICES; do echo "--- $d"; kubectl -n "$NS" logs "deploy/openidx-$d" --tail=5 || true; done
  exit 1
fi
kubectl -n "$NS" rollout status statefulset --timeout=300s -l app.kubernetes.io/name=elasticsearch

say "sign in"
kubectl -n "$NS" get secret openidx-initial-admin -o jsonpath='{.data.password}' | base64 -d > "$WORK/password"
address="$(kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}')"
mkdir "$WORK/curl"
printf 'resolve = "%s:443:%s"\ncacert = "%s"\n' "$HOST" "$address" "$WORK/edge.crt" > "$WORK/curl/.curlrc"
export CURL_HOME="$WORK/curl"
OPENIDX_ADMIN_PASSWORD_FILE="$WORK/password" LITE_SMOKE_TOKEN_OUT="$WORK/token" \
  bash scripts/lite-smoke.sh "https://$HOST"
# Creating the user and denying their request are administrative writes: the
# chart enforces STEPUP_GATE in production, so they need a second factor.
ADMIN_TOKEN_FILE="$WORK/token" OPENIDX_ADMIN_PASSWORD_FILE="$WORK/password" \
  bash scripts/admin-second-factor.sh "https://$HOST"
ADMIN_TOKEN_FILE="$WORK/token" bash scripts/end-user-smoke.sh "https://$HOST"

say "a published application"
# The demo application: the console image's nginx with a configuration of its
# own, as a pod the chart knows nothing about.
kubectl -n "$NS" create configmap smoke-upstream --from-file=default.conf=scripts/lib/smoke-upstream.conf
kubectl -n "$NS" apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: smoke-upstream
  labels: {app: smoke-upstream}
spec:
  containers:
    - name: nginx
      image: $REGISTRY/admin-console:$TAG
      ports: [{containerPort: 8080}]
      readinessProbe: {httpGet: {path: /, port: 8080}}
      volumeMounts: [{name: conf, mountPath: /etc/nginx/conf.d}]
  volumes:
    - name: conf
      configMap: {name: smoke-upstream}
---
apiVersion: v1
kind: Service
metadata:
  name: smoke-upstream
spec:
  selector: {app: smoke-upstream}
  ports: [{port: 8080}]
EOF
kubectl -n "$NS" wait --for=condition=Ready pod/smoke-upstream --timeout=120s
# A ready pod is not yet a reachable Service: its address and name take effect a
# moment later, and the proxy answers 502 until then. Asked from the proxy's pod.
for i in $(seq 30); do
  kubectl -n "$NS" exec deploy/openidx-access-service -- wget -q -O /dev/null http://smoke-upstream:8080/ 2>/dev/null && break
  [ "$i" -lt 30 ] || { echo "the demo application's Service does not answer"; exit 1; }
  sleep 1
done
ADMIN_TOKEN_FILE="$WORK/token" APP_SMOKE_DOMAIN="$APPS_DOMAIN" APP_SMOKE_CACERT="$WORK/apps-tls/fullchain.pem" \
  APP_SMOKE_CONNECT="$address:443" APP_SMOKE_UPSTREAM="http://smoke-upstream:8080" \
  bash scripts/published-app-smoke.sh "https://$HOST"

say "an unchanged upgrade keeps what was generated"
digest() {
  for s in generated-keys service-tls internal-token db-roles initial-admin; do
    kubectl -n "$NS" get secret "openidx-$s" -o jsonpath='{.data}'
  done
  kubectl -n "$NS" get secret openidx-datastore-tls openidx-datastore-auth -o jsonpath='{.items[*].data}'
}
before="$(digest | sha256sum)"
helm upgrade openidx "$CHART" -n "$NS" --reuse-values --timeout 5m >/dev/null
[ "$before" = "$(digest | sha256sum)" ] || { echo "the upgrade changed a generated Secret"; exit 1; }
echo "signed in on kind, and an upgrade keeps the generated Secrets"
