#!/usr/bin/env bash
# Seeds the STATIC OpenIDX edge routes into the fresh APISIX (oidx-apisix, :9280,
# etcd prefix /apisix-oidx). Idempotent (PUT = upsert). Re-run only if the etcd
# store is reset — these routes normally persist in etcd across reboots.
#
# NOTE: the per-app BrowZer routes (browzer-<app host>[-oidc]) are NOT here —
# the access-service's APISIX reconciler manages those off proxy_routes.
set -euo pipefail
ADMIN=${APISIX_ADMIN_URL:-http://127.0.0.1:9280}
KEY=${APISIX_ADMIN_KEY:-CHANGE_ME_ADMIN_KEY}
# The public names come from the services' own settings (scripts/lib/site.sh).
# shellcheck source=scripts/lib/site.sh
. "${SITE_LIB:-$(dirname "${BASH_SOURCE[0]}")/../../scripts/lib/site.sh}"
SITE_HOST=$(site_host) || exit 1
APPS_DOMAIN=$(apps_domain) || exit 1
CERT=${EDGE_TLS_CERT:-$HOME/oidx-runtime/oidx-tls/fullchain.pem}
KEYF=${EDGE_TLS_KEY:-$HOME/oidx-runtime/oidx-tls/key.pem}

# Management API allow-list -- SITE SPECIFIC, override per deployment.
# When the edge is published through a NAT this MUST exclude the LAN gateway
# address: a router doing source NAT (masquerade) rewrites every external
# request to its own LAN IP, so if that IP falls inside the allow-list the
# restriction silently becomes a no-op and the audit trail (actor_ip) collapses
# to a single address. Only destination NAT (port forwarding) should be used.
# See docs/ziti-nat-firewall-requirements.md.
MGMT_ALLOW_CIDRS=${MGMT_ALLOW_CIDRS:-'"127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"'}

# DARK_MODE controls how much of the platform is reachable at the public edge
# (see docs/superpowers/specs/2026-07-17-dark-platform-ziti-first-design.md):
#   off   (default) — today's full public route set.
#   tier2 — drop the management routes (admin, governance, audit, provisioning,
#           scim, access-except-enroll); Tier-0 (enroll, oauth-auth subset,
#           well-known, identity self-service, SPA) stays.
#   tier1 — additionally drop self-service + SPA; only the Tier-0 bootstrap
#           (enroll, oauth-auth subset, well-known) stays public.
# Tier 0 is ALWAYS seeded — darking it would brick bootstrap.
DARK_MODE=${DARK_MODE:-off}
# DRY_RUN=1 prints the route names that WOULD be seeded (for tests) without
# touching APISIX.
DRY_RUN=${DRY_RUN:-0}

_put_real() { curl -fsS -o /dev/null -w "  route %-26s -> %{http_code}\n" "$1" \
        -X PUT -H "X-API-KEY: $KEY" "$ADMIN/apisix/admin/routes/$1" -d "$2"; }
put() { if [ "$DRY_RUN" = "1" ]; then echo "put $1"; else _put_real "$1" "$2"; fi; }
_put_global_real() { curl -fsS -o /dev/null -w "  global %-25s -> %{http_code}\n" "$1" \
        -X PUT -H "X-API-KEY: $KEY" "$ADMIN/apisix/admin/global_rules/$1" -d "$2"; }
put_global() { if [ "$DRY_RUN" = "1" ]; then echo "global $1"; else _put_global_real "$1" "$2"; fi; }

# --- Client-IP chain (global-scale plan task 0.2) ---
# When an anycast/CDN edge is placed in front of this APISIX, every TCP peer is
# the provider and remote_addr stops meaning "the client". Every per-IP control
# downstream (limit-req keys, the services' auth-path limiter, audit actor_ip,
# known-IP device trust, geo rules) then sees ONE address for the whole world:
# one attacker can 429 everyone. EDGE_TRUSTED_CIDRS is the provider's published
# address list (comma-separated); when set, a global real-ip rule rewrites
# remote_addr from X-Forwarded-For, trusting only those hops. Left empty when
# THIS APISIX is the true edge (no hop in front) — then remote_addr is already
# the client and a real-ip rule would only add a way to forge it.
# Keep the same list in the backend services' OIDX_TRUSTED_PROXIES /
# OIDX_EDGE_TRUSTED_CIDRS so the second hop (APISIX -> service) is trusted too.
EDGE_TRUSTED_CIDRS=${EDGE_TRUSTED_CIDRS:-}
if [ -n "$EDGE_TRUSTED_CIDRS" ]; then
  _cidrs_json=$(printf '%s' "$EDGE_TRUSTED_CIDRS" | tr -d ' ' | awk -F, '{for(i=1;i<=NF;i++){if($i!=""){printf "%s\"%s\"", (n++?",":""), $i}}}')
  put_global edge-real-ip "{\"plugins\":{\"real-ip\":{\"source\":\"http_x_forwarded_for\",\"recursive\":true,\"trusted_addresses\":[${_cidrs_json}]}}}"
else
  echo "  (EDGE_TRUSTED_CIDRS empty: no real-ip global rule; correct only if this APISIX is the true edge)" >&2
fi

# --- Origin cloaking, application half (global-scale plan task 1.2, §5.2) ---
# The network half (NSG service tag / security group) says "only the edge's
# ranges may connect". That is not enough on its own: a service tag admits
# EVERY tenant's Front Door, and a CloudFront range admits every CloudFront
# distribution. So the edge also proves WHICH edge it is, with a header only
# our profile sends, and this origin refuses anything without it — before the
# request reaches a service, at priority above every route.
#
#   Azure Front Door : EDGE_ORIGIN_VERIFY_HEADER=X-Azure-FDID
#                      EDGE_ORIGIN_VERIFY_VALUE=<profile resource GUID>
#   AWS CloudFront   : X-Edge-Origin-Verify + the module's generated secret
#   Cloudflare       : leave EMPTY — it proves itself with mTLS (Authenticated
#                      Origin Pulls), which is stronger than a header and is
#                      configured on the listener, not here.
EDGE_ORIGIN_VERIFY_HEADER=${EDGE_ORIGIN_VERIFY_HEADER:-}
EDGE_ORIGIN_VERIFY_VALUE=${EDGE_ORIGIN_VERIFY_VALUE:-}
if [ -n "$EDGE_ORIGIN_VERIFY_HEADER" ] && [ -n "$EDGE_ORIGIN_VERIFY_VALUE" ]; then
  _hdr_lc=$(printf '%s' "$EDGE_ORIGIN_VERIFY_HEADER" | tr 'A-Z' 'a-z')
  put_global edge-origin-verify "{\"plugins\":{\"request-validation\":{\"header_schema\":{\"type\":\"object\",\"required\":[\"${_hdr_lc}\"],\"properties\":{\"${_hdr_lc}\":{\"type\":\"string\",\"enum\":[\"${EDGE_ORIGIN_VERIFY_VALUE}\"]}}},\"rejected_code\":403,\"rejected_msg\":\"direct origin access is refused\"}}}"
else
  echo "  (EDGE_ORIGIN_VERIFY_HEADER/VALUE empty: origin accepts any caller the network lets through — correct only for Cloudflare mTLS or a true edge)" >&2
fi

# --- TLS (the apps domain's wildcard) ---
if [ "$DRY_RUN" != "1" ]; then
for f in "$CERT" "$KEYF"; do
  [ -r "$f" ] || { echo "ERROR: $f is not readable; set EDGE_TLS_CERT and EDGE_TLS_KEY" >&2; exit 1; }
done
# The id of the certificate object in APISIX. Keep the one an edge already has:
# two objects for one name leave it to APISIX which certificate is served.
python3 - "$ADMIN" "$KEY" "$CERT" "$KEYF" "$APPS_DOMAIN" "${EDGE_SSL_ID:-edge-wildcard}" <<'PY'
import json,sys,urllib.request
admin,key,certf,keyf,domain,ssl_id=sys.argv[1:7]
body=json.dumps({"cert":open(certf).read(),"key":open(keyf).read(),"snis":["*."+domain,domain]}).encode()
r=urllib.request.Request(f"{admin}/apisix/admin/ssls/{ssl_id}",data=body,method="PUT",
  headers={"X-API-KEY":key,"Content-Type":"application/json"})
print(f"  ssl  {ssl_id:<24} ->",urllib.request.urlopen(r).status)
PY
fi

H='"hosts":["'"$SITE_HOST"'"]'

# --- Per-source concurrent-connection ceilings (global-scale plan task 0.3) ---
# A slow-body or long-poll flood spends OPEN connections, not request rate.
# limit-conn bounds how many one source may hold at once; keyed on remote_addr,
# which is the client after the real-ip rule above (or natively when this APISIX
# is the true edge). ISSUE-facing routes (oauth, identity, enroll, well-known)
# get more headroom than management routes, which are the first to shed.
LC_ISSUE='"limit-conn":{"conn":200,"burst":50,"default_conn_delay":0.1,"key_type":"var","key":"remote_addr","rejected_code":429}'
LC_ADMIN='"limit-conn":{"conn":100,"burst":25,"default_conn_delay":0.1,"key_type":"var","key":"remote_addr","rejected_code":429}'
LC_DISCOVERY='"limit-conn":{"conn":1000,"burst":200,"default_conn_delay":0.1,"key_type":"var","key":"remote_addr","rejected_code":429}'
# ISSUE upstream: never retry (a retry multiplies the attack it fails under),
# give up fast so a stalled backend sheds instead of queueing.
UP_ISSUE='"retries":0,"timeout":{"connect":3,"send":10,"read":10}'

# --- Operational endpoints: closed at the edge (task 0.4), every DARK_MODE ---
# /health/ready pings every dependency and reports each one's status and
# latency; /metrics is the whole Prometheus surface. Probes and the scraper are
# local to the box; the internet gets 404 before any upstream is consulted.
put openidx-deny-health "{$H,\"uris\":[\"/health\",\"/health/*\",\"/ready\",\"/metrics\",\"/oauth/health\"],\"priority\":100,\"plugins\":{\"fault-injection\":{\"abort\":{\"http_status\":404,\"body\":\"{\\\"error\\\":\\\"not found\\\"}\"}}},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8005\":1}}}"

# --- Audit event ingestion: closed at the edge, every DARK_MODE ---
# POST /api/v1/audit/events is how OpenIDX's own services write to the audit
# trail, over loopback with the internal service token (INTERNAL_SERVICE_TOKEN).
# Nothing outside has a reason to reach it. Only POST is caught, so the
# console's GET of the same path still reaches openidx-api-audit; in the dark
# modes, where that route is not seeded, this stays so no catch-all can take
# the path instead. scripts/check-audit-ingest-edges.sh keeps it here.
put openidx-deny-audit-ingest "{$H,\"uris\":[\"/api/v1/audit/events\",\"/api/v1/audit/events/\"],\"methods\":[\"POST\"],\"priority\":90,\"plugins\":{\"fault-injection\":{\"abort\":{\"http_status\":404,\"body\":\"{\\\"error\\\":\\\"not found\\\"}\"}}},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8005\":1}}}"

# ===========================================================================
# TIER 0 — always public (the bootstrap gate; darking it bricks enrollment).
# ===========================================================================
# The enroll door: the ONLY /api/v1/access/* path public in dark mode. Higher
# priority than the (off-mode) /api/v1/access/* catch-all so it always wins.
put openidx-api-enroll       "{$H,\"uri\":\"/api/v1/access/enroll\",\"priority\":45,\"plugins\":{$LC_ISSUE},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8007\":1}}}"
# OAuth login/token/JWKS surface — required to obtain a token / for BrowZer login.
put openidx-oauth            "{$H,\"uris\":[\"/oauth/*\",\"/eam/*\"],\"priority\":30,\"plugins\":{$LC_ISSUE},\"upstream\":{\"type\":\"roundrobin\",$UP_ISSUE,\"nodes\":{\"127.0.0.1:8006\":1}}}"
put openidx-wellknown        "{$H,\"uri\":\"/.well-known/*\",\"priority\":30,\"plugins\":{$LC_DISCOVERY},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8006\":1}}}"

# ===========================================================================
# TIER 1 — self-service + SPA (public in off/tier2, dark in tier1).
# ===========================================================================
if [ "$DARK_MODE" = "off" ] || [ "$DARK_MODE" = "tier2" ]; then
  # OpenIDX's MCP endpoint, for an outside AI client acting for one person. It
  # authenticates every request itself (a token minted for it, RFC 8707, and
  # the organization's client allowlist) and answers 404 unless
  # MCP_RESOURCE_URL is set. Self-service, so this tier, above the off-mode
  # /api/v1/access/* catch-all.
  put openidx-api-mcp          "{$H,\"uri\":\"/api/v1/access/mcp\",\"priority\":45,\"plugins\":{$LC_ISSUE},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8007\":1}}}"
  put openidx-api-identity     "{$H,\"uri\":\"/api/v1/identity/*\",\"priority\":30,\"plugins\":{$LC_ISSUE},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8001\":1}}}"
  # enable_websocket: this /* catch-all fronts nginx :8443, which serves the
  # Guacamole PAM console at /guacamole/*. Guacamole's session tunnel is a
  # WebSocket; without this APISIX drops the Upgrade and the browser authenticates
  # but the tunnel to guacd never establishes (session won't open).
  put openidx-spa              "{$H,\"uri\":\"/*\",\"priority\":10,\"enable_websocket\":true,\"upstream\":{\"type\":\"roundrobin\",\"scheme\":\"https\",\"pass_host\":\"pass\",\"nodes\":{\"127.0.0.1:8443\":1},\"tls\":{\"verify\":false}}}"
fi

# ===========================================================================
# TIER 2 — management/data planes (public only in off; dark in tier2 + tier1).
# ===========================================================================
if [ "$DARK_MODE" = "off" ]; then
  put openidx-api-governance   "{$H,\"uri\":\"/api/v1/governance/*\",\"priority\":30,\"plugins\":{$LC_ADMIN},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8002\":1}}}"
  put openidx-api-provisioning "{$H,\"uri\":\"/api/v1/provisioning/*\",\"priority\":30,\"plugins\":{$LC_ADMIN},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8003\":1}}}"
  put openidx-api-audit        "{$H,\"uri\":\"/api/v1/audit/*\",\"priority\":30,\"plugins\":{$LC_ADMIN},\"enable_websocket\":true,\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8004\":1}}}"
  put openidx-api-access       "{$H,\"uri\":\"/api/v1/access/*\",\"priority\":30,\"plugins\":{$LC_ADMIN},\"enable_websocket\":true,\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8007\":1}}}"
  # /api/v1/oauth/* (OAuth client management) is owned by the oauth-service :8006,
  # NOT admin-api — it must out-prioritize the /api/* admin catch-all below.
  put openidx-api-oauth        "{$H,\"uri\":\"/api/v1/oauth/*\",\"priority\":30,\"plugins\":{$LC_ADMIN},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8006\":1}}}"
  # /api/v1/saml/* (SAML SP management) is also oauth-service :8006.
  put openidx-api-saml         "{$H,\"uri\":\"/api/v1/saml/*\",\"priority\":30,\"plugins\":{$LC_ADMIN},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8006\":1}}}"
  put openidx-api-admin        "{$H,\"uri\":\"/api/*\",\"priority\":20,\"plugins\":{$LC_ADMIN},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8005\":1}}}"
  put openidx-scim             "{$H,\"uri\":\"/scim/*\",\"priority\":30,\"plugins\":{$LC_ADMIN},\"upstream\":{\"type\":\"roundrobin\",\"nodes\":{\"127.0.0.1:8003\":1}}}"
fi

# --- infra hosts ---
put browzer-host '{"hosts":["browzer.'"$APPS_DOMAIN"'"],"uri":"/*","priority":20,"enable_websocket":true,"upstream":{"type":"roundrobin","scheme":"https","pass_host":"rewrite","upstream_host":"browzer.'"$APPS_DOMAIN"'","nodes":{"127.0.0.1:8445":1},"tls":{"verify":false},"timeout":{"connect":60,"send":86400,"read":86400}}}'
put ctrl-host    '{"hosts":["ctrl.'"$APPS_DOMAIN"'"],"uri":"/*","priority":20,"enable_websocket":true,"upstream":{"type":"roundrobin","scheme":"https","pass_host":"pass","nodes":{"127.0.0.1:1280":1},"tls":{"verify":false},"timeout":{"connect":60,"send":86400,"read":86400}}}'

# Ziti management/console/fabric API: internal networks only.
#
# The controller must be reachable from the internet for clients to enrol and
# open sessions — that is the whole point of an overlay. The MANAGEMENT plane is
# a different matter: creating identities, editing policies and enrolling
# routers all live under /edge/management/v1, the ZAC admin console under /zac
# + /ziti-console, and fabric ops under /fabric/v1. Each demands credentials
# (401 without them), but an authenticated endpoint exposed to the internet is
# still a credential-guessing surface on the control plane of the whole network.
#
# DEFENCE IN DEPTH — two independent layers, because APISIX alone is bypassable:
#   1. Controller config.yml splits the single :1280 web listener into
#      `client-public` (0.0.0.0:1280 — edge-client + edge-oidc only) and
#      `management-local` (127.0.0.1:1281 — edge-management + fabric + zac).
#      So even if someone port-forwards the public edge STRAIGHT to :1280
#      (bypassing APISIX entirely, as observed 2026-08-17), the management APIs
#      simply are not served there — measured: DIRECT :1280 /edge/management ->
#      404, DIRECT :1281 -> 200. See deployments/apisix-edge/ziti-controller/.
#   2. These APISIX routes ip-restrict the management plane on the :443 path and
#      point at the loopback-only :1281 listener.
#
# Higher priority than ctrl-host so they win for these path prefixes; the
# catch-all above is left untouched, so client and enrolment traffic is
# unaffected.
#
# ip-restriction matches on the real TCP source (remote_addr), not on
# X-Forwarded-For, so it cannot be bypassed by forging a header.
put ctrl-mgmt-restricted '{"hosts":["ctrl.'"$APPS_DOMAIN"'"],"uri":"/edge/management/v1/*","priority":70,"enable_websocket":true,"plugins":{"ip-restriction":{"whitelist":['"${MGMT_ALLOW_CIDRS}"']}},"upstream":{"type":"roundrobin","scheme":"https","pass_host":"pass","nodes":{"127.0.0.1:1281":1},"tls":{"verify":false},"timeout":{"connect":60,"send":86400,"read":86400}}}'
put ctrl-zac-restricted '{"hosts":["ctrl.'"$APPS_DOMAIN"'"],"uris":["/zac","/zac/*","/ziti-console","/ziti-console/*"],"priority":70,"enable_websocket":true,"plugins":{"ip-restriction":{"whitelist":['"${MGMT_ALLOW_CIDRS}"']}},"upstream":{"type":"roundrobin","scheme":"https","pass_host":"pass","nodes":{"127.0.0.1:1281":1},"tls":{"verify":false},"timeout":{"connect":60,"send":86400,"read":86400}}}'
put ctrl-fabric-restricted '{"hosts":["ctrl.'"$APPS_DOMAIN"'"],"uri":"/fabric/v1/*","priority":70,"enable_websocket":true,"plugins":{"ip-restriction":{"whitelist":['"${MGMT_ALLOW_CIDRS}"']}},"upstream":{"type":"roundrobin","scheme":"https","pass_host":"pass","nodes":{"127.0.0.1:1281":1},"tls":{"verify":false},"timeout":{"connect":60,"send":86400,"read":86400}}}'

# --- *.$APPS_DOMAIN one-click apps -> access-proxy (auth enforced by the proxy itself) ---
put access-proxy-wildcard '{"hosts":["*.'"$APPS_DOMAIN"'"],"uri":"/*","priority":-50,"enable_websocket":true,"upstream":{"type":"roundrobin","scheme":"http","pass_host":"pass","nodes":{"127.0.0.1:8007":1},"timeout":{"connect":60,"send":86400,"read":86400}}}'

echo "Edge routes seeded."
