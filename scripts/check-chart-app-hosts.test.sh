#!/usr/bin/env bash
# Self-test for the application-host Ingress of the Helm chart (ingress.appHosts):
# a wildcard rule that sends *.<apps domain> to the access service, with a body
# limit and timeouts for application traffic, an overlay identity held in a
# Secret, no catch-all, and the client's organization headers removed before
# the access service sees them. Off by default, and off renders nothing new.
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
  # Every generated secret is pinned: a render with random values differs
  # from itself, and the byte-for-byte check below would be meaningless.
  --set secrets.internalServiceToken=render-only-internal-token
  --set secrets.appPassword=render-only-app-password
  --set secrets.bypassPassword=render-only-bypass-password
  --set secrets.postgresPassword=render-only-not-a-credential
  --set secrets.redisPassword=render-only-not-a-credential
  --set secrets.encryptionKey=render-only-not-a-credential32b
  --set config.oauthIssuer=https://auth.render-only.invalid
)
# An application-host set that renders: the domain and the TLS secret are
# example names, and the overlay identity is a Secret the operator holds.
AH=(
  --set ingress.appHosts.enabled=true
  --set ingress.appHosts.domain=apps.example.test
  --set ingress.appHosts.tlsSecretName=apps-example-test-tls
  --set accessService.ziti.identitySecret=openidx-ziti-identity
)

# The checks live in Python so they read the manifests as data, not as text.
cat > "$WORK/check.py" <<'PYEOF'
import sys, yaml

case, path = sys.argv[1], sys.argv[2]
docs = [d for d in yaml.safe_load_all(open(path)) if d]

def ingresses():
    return [d for d in docs if d["kind"] == "Ingress"]

def app_ingress():
    found = [d for d in ingresses() if d["metadata"]["name"].endswith("-app-hosts")]
    assert len(found) == 1, f"want one *-app-hosts Ingress, got {[d['metadata']['name'] for d in ingresses()]}"
    return found[0]

def access_service():
    return next(d for d in docs if d["kind"] == "Service" and d["metadata"]["name"].endswith("-access-service"))

def access_deployment():
    return next(d for d in docs if d["kind"] == "Deployment" and d["metadata"]["name"].endswith("-access-service"))

def snippet(ing):
    return ing["metadata"].get("annotations", {}).get("nginx.ingress.kubernetes.io/configuration-snippet", "")

CLEAR = 'more_clear_input_headers "X-Org-Slug" "X-Org-ID";'

if case == "absent":
    names = [d["metadata"]["name"] for d in ingresses()]
    assert not any(n.endswith("-app-hosts") for n in names), names
    assert "more_clear_input_headers" not in open(path).read()
elif case == "rule":
    ing = app_ingress()
    rules = ing["spec"]["rules"]
    assert len(rules) == 1, rules
    assert rules[0]["host"] == "*.apps.example.test", rules[0]
    paths = rules[0]["http"]["paths"]
    assert len(paths) == 1, paths
    p = paths[0]
    assert p["path"] == "/" and p["pathType"] == "Prefix", p
    svc = p["backend"]["service"]
    assert svc["name"] == access_service()["metadata"]["name"], svc
    assert svc["port"]["name"] == "http", svc
    assert "defaultBackend" not in ing["spec"], "a default backend would catch every unknown host"
elif case == "tls":
    ing = app_ingress()
    tls = ing["spec"]["tls"]
    assert tls == [{"hosts": ["*.apps.example.test"], "secretName": "apps-example-test-tls"}], tls
elif case == "no-catch-all":
    ing = app_ingress()
    for r in ing["spec"]["rules"]:
        h = r.get("host", "")
        assert h.startswith("*.") and "*" not in h[2:] and h != "*.", f"rule host {h!r} is not a wildcard under the apps domain"
elif case == "limits":
    a = app_ingress()["metadata"]["annotations"]
    assert a["nginx.ingress.kubernetes.io/proxy-body-size"] == "1g", a
    # 10 minute event streams and 6 minute silent WebSockets must survive; the
    # read timeout is idle time between reads, so it must exceed both.
    for k in ("proxy-read-timeout", "proxy-send-timeout"):
        assert int(a["nginx.ingress.kubernetes.io/" + k]) >= 900, (k, a)
    assert a["nginx.ingress.kubernetes.io/proxy-buffering"] == "off", a
elif case == "org-header":
    s = snippet(app_ingress())
    assert CLEAR in s, s
elif case == "org-header-with-origin-verify":
    s = snippet(app_ingress())
    assert CLEAR in s and "return 403;" in s, s
elif case == "hash-matches-remote-support":
    rs = next(d for d in ingresses() if d["metadata"]["name"].endswith("-remote-support"))
    want = rs["metadata"]["annotations"]["nginx.ingress.kubernetes.io/upstream-hash-by"]
    got = app_ingress()["metadata"]["annotations"].get("nginx.ingress.kubernetes.io/upstream-hash-by")
    assert got == want, (got, want)
elif case == "identity-secret":
    vols = access_deployment()["spec"]["template"]["spec"]["volumes"]
    v = next(x for x in vols if x["name"] == "ziti-identity")
    assert v == {"name": "ziti-identity", "secret": {"secretName": "openidx-ziti-identity"}}, v
elif case == "no-app-hosts-no-clear":
    # Off means off: the API Ingress carries no org-header removal either.
    for d in ingresses():
        assert CLEAR not in snippet(d), d["metadata"]["name"]
else:
    raise SystemExit(f"unknown case {case}")
PYEOF

render() { # render <out> [--set ...]
  local out="$1"; shift
  "$HELM" template openidx "$CHART" "${BASE[@]}" "$@" > "$out" 2> "$out.err"
}

ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails+1)); }

# expect_render <label> <case> [--set ...]: renders, then runs the case on it.
expect_render() {
  local label="$1" case="$2"; shift 2
  local out="$WORK/$case-$RANDOM.yaml"
  if ! render "$out" "$@"; then
    bad "$label: render failed: $(head -c 400 "$out.err")"; return
  fi
  if python3 -I "$WORK/check.py" "$case" "$out" 2> "$out.check"; then
    ok "$label"
  else
    bad "$label: $(cat "$out.check")"
  fi
}

# expect_refused <label> <message fragment> [--set ...]: the render must fail,
# and say why.
expect_refused() {
  local label="$1" want="$2"; shift 2
  local out="$WORK/refused-$RANDOM.yaml"
  if render "$out" "$@"; then
    bad "$label: render succeeded, expected a refusal"; return
  fi
  if grep -q -- "$want" "$out.err"; then
    ok "$label"
  else
    bad "$label: refused, but not for the reason: $(head -c 400 "$out.err")"
  fi
}

# 1. Off by default: nothing new is rendered.
expect_render "default render has no application-host Ingress" absent
expect_render "default render carries no organization-header removal" no-app-hosts-no-clear
render "$WORK/explicit-off.yaml" --set ingress.appHosts.enabled=false
render "$WORK/default.yaml"
if cmp -s "$WORK/default.yaml" "$WORK/explicit-off.yaml"; then ok "explicit enabled=false renders byte-for-byte the default"; else bad "explicit enabled=false differs from the default render"; fi

# 2. On: one wildcard rule to the access service, with TLS from its own secret.
expect_render "wildcard rule reaches the access service on http" rule "${AH[@]}"
expect_render "the wildcard host has its own TLS secret" tls "${AH[@]}"
expect_render "no catch-all: every rule host is a wildcard under the domain" no-catch-all "${AH[@]}"
expect_render "body limit and timeouts fit application traffic" limits "${AH[@]}"
expect_render "the client's organization headers are removed before the access service" org-header "${AH[@]}"
expect_render "the removal survives the origin-verify snippet" org-header-with-origin-verify "${AH[@]}" \
  --set edge.originVerify.header=X-Edge-Verify --set edge.originVerify.value=render-only-edge-value
expect_render "upstream hash matches the remote-support Ingress on the same upstream" hash-matches-remote-support "${AH[@]}"
expect_render "overlay identity is the operator's Secret" identity-secret "${AH[@]}"

# 3. Refusals: a value that would widen the rule, or a missing one, stops the render.
expect_refused "a wildcard in the domain value is refused" "must be the bare apps domain" \
  --set ingress.appHosts.enabled=true --set ingress.appHosts.domain='*.apps.example.test' \
  --set ingress.appHosts.tlsSecretName=apps-example-test-tls --set accessService.ziti.identitySecret=openidx-ziti-identity
expect_refused "an empty domain is refused" "ingress.appHosts.domain is required" \
  --set ingress.appHosts.enabled=true --set ingress.appHosts.tlsSecretName=apps-example-test-tls \
  --set accessService.ziti.identitySecret=openidx-ziti-identity
expect_refused "a missing TLS secret name is refused" "ingress.appHosts.tlsSecretName is required" \
  --set ingress.appHosts.enabled=true --set ingress.appHosts.domain=apps.example.test \
  --set accessService.ziti.identitySecret=openidx-ziti-identity
expect_refused "an overlay identity that is not a Secret is refused" "accessService.ziti.identitySecret is required" \
  --set ingress.appHosts.enabled=true --set ingress.appHosts.domain=apps.example.test \
  --set ingress.appHosts.tlsSecretName=apps-example-test-tls

# 4. Off without the API Ingress: appHosts needs ingress.enabled, like the other rules.
render "$WORK/ingress-off.yaml" --set ingress.enabled=false "${AH[@]}"
if python3 -I "$WORK/check.py" absent "$WORK/ingress-off.yaml"; then ok "ingress.enabled=false renders no application-host Ingress"; else bad "ingress.enabled=false still renders an application-host Ingress"; fi

if [ "$fails" -gt 0 ]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "all application-host chart checks passed"
