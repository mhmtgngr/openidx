# OpenIDX APISIX edge — deployment runbook

Reference deployment of the OpenIDX `:443` edge on **Apache APISIX**, as run on the
acme.example box. APISIX is the single TLS edge; the access-service pushes per-app
BrowZer routes dynamically via the Admin API; nginx is reduced to the admin-console
SPA static upstream. See `docs/OPENIDX_CLIENTLESS_EDGE_ARCHITECTURE.md` for the
full architecture.

> **Adapt before reuse:** paths here are this box's (`/home/openidx/oidx-runtime`,
> `*.acme.example`). Replace `CHANGE_ME_*` placeholders (admin key, secrets) and the
> hostnames/paths for your environment. **Never commit real secrets.**

## Topology

```
Browser ─https:443─► APISIX (oidx-apisix, host-net, etcd prefix /apisix-oidx)
   ├─ <app>.acme.example           → bootstrapper :8445 (SNI per app; reconciler-managed)
   │    + /…/signin-oidc POST  → hop port (OIDC form_post bypass; OFF by default —
   │      see note below; only enable if the BrowZer SW can't tunnel the callback)
   ├─ openidx.acme.example /api/*  → backend services :8001–8007
   │                 /api/v1/oauth/*,/api/v1/saml/* → :8006 (client/SP mgmt; beat /api/* admin)
   │                 /oauth,/.well-known → :8006 · /scim → :8003
   │                 /* (SPA) → nginx :8443 (static)
   ├─ browzer.acme.example → :8445 · ctrl.acme.example → :1280
   └─ *.acme.example       → access-proxy :8007 (auth enforced by the proxy)
```

Ports: APISIX `:443` (edge TLS) / `:9444` (pre-cutover test) / `:9081` (http) /
`:9280` (Admin API). nginx `:8443` (SPA, internal). Shared **etcd** at
`127.0.0.1:2379` with a dedicated prefix `/apisix-oidx` (isolated from any other
APISIX on the same etcd).

## Files

| File | Purpose |
|------|---------|
| `config.yaml` | APISIX instance config (traditional/etcd role, `:443`+admin listeners, prefix `/apisix-oidx`). Set a real `admin_key`. |
| `seed-edge-routes.sh` | Idempotent seeder for the **static** routes (openidx APIs, oauth/scim, browzer/ctrl, `*.acme.example` access-proxy) + the `*.acme.example` SSL object. Run only to bootstrap or if etcd is reset. |
| `oidx-common.env.example` | Template for the backend services' shared `EnvironmentFile`. |
| `run-access.sh.example` | Template for the access-service launch wrapper (`~/oidx-runtime/run-access.sh`, referenced by `oidx-access.service`). The access-proxy uses a wrapper rather than an `EnvironmentFile` because it needs the Ziti/BrowZer/APISIX env. Fill the `CHANGE_ME_*` values; its `INTERNAL_SERVICE_TOKEN` must equal `common.env`'s. |
| `systemd/*.service` | User units for the access-service + the 7 backend services, incl. the API gateway (`oidx-gateway`, `:8008`) which also carries inline `GATEWAY_PORT` + upstream `*_SERVICE_URL` env (`Restart=always`, `EnvironmentFile`, `ExecStart` from `/home/openidx/oidx-runtime/bin`). |

The **per-app BrowZer routes** (`browzer-<app>-acme-example`) are NOT seeded here —
the access-service's APISIX reconciler creates/prunes them from `proxy_routes`
when `APISIX_EDGE_ENABLED=true` (see `internal/access/apisix_reconciler.go`).

### OIDC `form_post` bypass — OFF by default

For an app with its own external-IdP login (e.g. Entra, `response_mode=form_post`),
the IdP does a top-level cross-site POST to `…/signin-oidc`. **Leave this to the
overlay:** once BrowZer's WSS works, its service worker tunnels that POST over the
overlay, so the app's session cookie stays in the overlay's cookie context and
login works. A direct edge bypass route (`browzer-<app>-oidc` → hop) for the
callback is therefore **disabled by default** (`BROWZER_OIDC_CALLBACK_PATHS=""`).
Enabling it (e.g. `BROWZER_OIDC_CALLBACK_PATHS=signin-oidc,signout-callback-oidc`)
is a **fallback only** — and is actively harmful when the SW *can* tunnel the
callback: the session cookie gets set on the direct path, the overlay never sees
it, and the app **loops back to login**. Symptom in the hop access log: the
`POST /fm/signin-oidc` that loops carries an `X-Forwarded-For` (came direct via
the bypass); the one that succeeds has none (came via the overlay).

## Bring-up

1. **APISIX**: `podman run -d --name oidx-apisix --network host -v <repo>/deployments/apisix-edge/config.yaml:/usr/local/apisix/conf/config.yaml:ro docker.io/apache/apisix:latest` (point `etcd.host` at a running etcd; pick a unique `prefix`).
2. **TLS + static routes**: `APISIX_ADMIN_KEY=… ./seed-edge-routes.sh`.
3. **Backend services**:
   - **Build the binaries** into the runtime bin the units' `ExecStart` points at:
     `mkdir -p ~/oidx-runtime/bin && for s in identity-service governance-service provisioning-service audit-service gateway-service admin-api oauth-service access-service; do go build -o ~/oidx-runtime/bin/oidx-$s ./cmd/$s; done`
     (yields `oidx-identity-service` … `oidx-admin-api` … `oidx-access-service`, matching the unit names).
   - **Env**: copy `oidx-common.env.example` → `~/.config/oidx/common.env` and `run-access.sh.example` → `~/oidx-runtime/run-access.sh` (`chmod +x`); fill in real values in both. The access unit launches the wrapper (not an `EnvironmentFile`); its `INTERNAL_SERVICE_TOKEN` must match `common.env`.
   - **Agent installers**: the wrapper sets `AGENT_DOWNLOADS_DIR=~/oidx-runtime/downloads` (written out as an absolute path). Put the agent release's `OpenIDX-*.msi`, `*.deb` and `*.rpm` there (`mkdir -p ~/oidx-runtime/downloads && gh release download agent-vX.Y.Z --pattern 'OpenIDX-*.msi' --pattern '*.deb' --pattern '*.rpm' --pattern 'SHA256SUMS*' --pattern install.sh --clobber --dir ~/oidx-runtime/downloads`); old versions may stay, the manifest advertises the newest per platform. Leaving it unset falls back to `deployments/downloads` inside the repo checkout, which nothing in `scripts/box-deploy.sh` touches (its `swap` step replaces only `~/oidx-runtime/bin/oidx-*` and the console `dist/`) but which a `git clean -fdx` or re-clone empties.
   - **Units**: install `systemd/*.service` to `~/.config/systemd/user/`, then `systemctl --user daemon-reload && systemctl --user enable --now oidx-access oidx-identity oidx-governance oidx-provisioning oidx-audit oidx-admin-api oidx-oauth oidx-gateway`.
4. **BrowZer routes**: set `APISIX_EDGE_ENABLED=true`, `APISIX_ADMIN_URL`, `APISIX_ADMIN_KEY`, `APISIX_BOOTSTRAPPER_NODE` in the access-service env — the reconciler pushes them on start. Routes with an upstream pool are pushed too (`oidx-route-<route id>`), and APISIX serves them from the pool, not through the access proxy: set `APISIX_FORWARD_AUTH_URI` to the access service's `/api/v1/access/auth/decide` as APISIX reaches it, and each such route that requires sign-in is rendered with a `forward-auth` plugin and a `/access/.auth/*` route to the access service. One with an inline policy and no sign-in is rendered with the plugin alone. While it is empty neither kind is rendered. The decide request must also carry `X-Forwarded-Method` and `X-Forwarded-Uri` (the request's method and target): a route whose inline policy reads `request.method` or `request.path` is refused when either is missing. The nginx reference sets both; confirm that the `forward-auth` plugin of your APISIX version sends them before you rely on such a rule.
5. **nginx (SPA upstream)** on `:8443` and the bootstrapper/hop/ziti containers: enable as `podman generate systemd --name <c>` user units (start-existing) so they return on reboot under `loginctl enable-linger`.
6. **OpenZiti edge router — BrowZer WSS**: the router needs a `wss` edge listener + `alt_server_certs` (the `*.acme.example` cert) for the clientless BrowZer path, which the quickstart bootstrap does NOT generate. See [`ziti-router/README.md`](ziti-router/README.md) + `ziti-router/setup-router-wss.sh`. Without it the BrowZer runtime errors `1007 — No WSS-Enabled Routers found`.

## Application hosts

An application host is the host of an enabled route that is not BrowZer-enabled
and has no upstream pool. When `APISIX_EDGE_ENABLED` is on and
`APISIX_FORWARD_AUTH_URI` names the access service's decide endpoint, the
reconciler sends each such host to the access service. For each one it renders
a route named `oidx-route-<route id>` (`BuildEdgeRoutesForApplicationHosts`,
`internal/access/edge_routes.go`):

- `hosts` is the route's host, `uri` is `/*` (so the sign-in paths are covered
  by the same route), and websocket is enabled;
- the identity headers (`namedIdentityHeaders`) are removed from the request
  before it goes on;
- the upstream is the access service at the decide endpoint's address, with the
  browser's `Host` kept.

The access service then serves the host itself: it redirects a page request to
sign-in, applies the route's rules, and proxies to the application. The edge
does not run the `forward-auth` plugin for these hosts.

No application-host route is rendered for:

- a route with an upstream pool (served from the pool, see step 4);
- a BrowZer-enabled route (rendered by the BrowZer reconciler);
- a disabled route, or a route with no host;
- a wildcard host (its name contains `*`);
- one of OpenIDX's own hosts: the access proxy domain, the public base URL, the
  OAuth issuer, or the host of `APISIX_FORWARD_AUTH_URI`;
- an internal name: an IP address, a single-label name, a name ending in `.svc`,
  `.cluster.local`, `.localhost` or `.localdomain`, or
  `<release>-access-service.<namespace>`.

With `APISIX_FORWARD_AUTH_URI` empty, no application-host route is rendered and
the access service logs that application hosts are not routed at the edge.

## Cutover model (APISIX-front + nginx-fallback)

During migration APISIX took `:443` while nginx moved to `:8443`, with a low-priority
catch-all route (`uri:/*`, `priority:-100`) → nginx as the safety net. Hosts were
migrated to native routes one phase at a time (BrowZer → admin/API → infra →
access-proxy); the catch-all was removed once every host had a native route, and
nginx trimmed to the SPA block. **Rollback** at any point: delete the offending
native route (traffic falls back to nginx) or, for a full revert, return `:443` to
nginx and stop APISIX's `:443` listener.

## Security notes

- `config.yaml` ships `admin_key: CHANGE_ME_ADMIN_KEY` and `allow_admin: 0.0.0.0/0` —
  set a strong key and tighten `allow_admin` for anything but a single-host dev box.
- `oidx-common.env.example` holds only placeholders. Keep the real env file outside
  the repo (this deployment uses `~/.config/oidx/common.env`).
