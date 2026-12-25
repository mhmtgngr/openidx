# Publishing a service on OpenIDX (clientless, zero-trust)

> **BrowZer is being retired (2026-12, [ADR 0005](adr/0005-web-access-through-the-identity-aware-proxy.md)).**
> The identity-aware proxy becomes the only zero-install path to web
> applications. This guide describes the BrowZer path as it works today; do not
> build a new deployment on it.

How to expose any internal/external web service — e.g. `secops.acme.example` — through
the OpenIDX clientless edge (APISIX + OpenZiti + BrowZer), with **no firewall
changes, no agent, and no requirement that the backend have a valid TLS cert**.

> TL;DR: pick a `*.acme.example` hostname, publish the route from the admin console,
> turn on **OpenZiti + BrowZer**, choose **hop** mode for anything that's
> external/HTTPS/Host-routed (this also makes a bad upstream cert a non-issue),
> register the hostname's redirect_uri on the BrowZer OAuth client, point DNS at
> the box. The public TLS is the `*.acme.example` wildcard — automatic for any
> subdomain.

---

## 1. Architecture (recap)

```
                         :443  (APISIX edge — TLS terminate, *.acme.example wildcard cert)
   Browser ──────────────────┬──────────────────────────────────────────────┐
   (anywhere,                 │ host = secops.acme.example → native APISIX route   │
    secops.acme.example →          ▼                                                │ other hosts
    the box)        ┌──────────────────┐                                      ▼
                    │ BrowZer          │   openidx.acme.example → SPA + APIs        access-proxy :8007
                    │ bootstrapper:8445│   browzer/ctrl.acme.example → infra
                    │ (serves WASM)    │
                    └────────┬─────────┘
        WASM + service worker│ + WSS to the router :3023 (browser-trusted *.acme.example cert)
                             ▼
   ┌──────────── OpenZiti overlay (controller + edge router) ───────────────────┐
   │  The browser dials a per-app Ziti SERVICE; the edge ROUTER hosts it via a   │
   │  host.v1 config. The user is authenticated to the overlay by BrowZer's own  │
   │  OIDC (OpenIDX). The app's origin (secops.acme.example) is preserved end to end. │
   └───────────────┬──────────────────────────────────┬─────────────────────────┘
        direct mode │ (router → upstream, end-to-end    │ hop mode (external / HTTPS /
        WASM TLS)   ▼  the browser validates the cert)  ▼ Host-routed upstreams)
              ┌───────────┐                      ┌──────────────────────────┐
              │ local dark│                      │ oidx-browzer-hop (nginx)  │
              │ service   │                      │ per-app port: Host-rewrite│
              │ 127.0.0.1 │                      │ + proxy_ssl_verify OFF →  │
              └───────────┘                      │ tolerates ANY upstream cert│
                                                 └─────────┬─────────────────┘
                                                           ▼ secops backend (any cert / http)
```

**Control plane:** you only ever set flags on the `proxy_routes` row (via the admin
console). The access-service reconcilers converge everything else:
- **Ziti reconciler** → creates the Ziti service, bind/dial/SERP policies, the
  `host.v1` config, and router hosting.
- **APISIX reconciler** → creates the public edge route `browzer-<slug>` (and prunes
  stale ones).
- **config generators** → bootstrapper targets + the per-app hop nginx config.

Full detail: `docs/OPENIDX_CLIENTLESS_EDGE_ARCHITECTURE.md`.

---

## 2. Add `secops.acme.example` — step by step

### 2.1 Create the proxy route (admin console)
**Access → Proxy Routes → Add route** (or **Applications → Publish**):
- **Name:** `secops`
- **Public host (from_url):** `https://secops.acme.example`
- **Upstream (to_url):** the real backend, e.g. `https://192.168.x.y` (HTTPS),
  `http://192.168.x.y:8080` (HTTP), or `http://192.168.x.y:9000` (local/dark). A
  loopback address such as `127.0.0.1` is refused: the access service does not
  connect to its own host or to the platform's addresses. Saving the route
  checks the address. A router or hop gateway is given the address the name had
  then: save the route again when the application's address changes.
- **Hosting mode:** see §3. Use **hop** for external/HTTPS/Host-routed apps,
  **direct** for a local dark service with a browser-trusted cert (or HTTP).

### 2.2 Turn on OpenZiti + BrowZer
On the route's action bar, flip **OpenZiti** then **BrowZer** (BrowZer depends on
Ziti). That sets `ziti_enabled` / `browzer_enabled` and triggers the reconcilers,
which create the Ziti service + the APISIX route + the hop block (if hop mode).

### 2.3 Register the redirect_uri on the BrowZer OAuth client
BrowZer authenticates the user to the overlay via OpenIDX OIDC. Each published
host must be an allowed redirect target on the **`browzer-client`** OAuth client:
add `https://secops.acme.example/` (and the BrowZer callback path it uses). **Admin →
Applications/OAuth clients → `browzer-client` → Redirect URIs.** *(Missing this →
the BrowZer login bounces.)*

### 2.4 Point DNS / hosts at the box
`secops.acme.example` must resolve to this box for the user's browser:
- Production: a DNS A/CNAME record for `secops.acme.example`.
- Test machine without DNS: `…/etc/hosts` → `<box-ip>  secops.acme.example`, or Chrome
  `--host-resolver-rules`.

### 2.5 Verify
```bash
# public TLS + bootstrap (expect 200, x-powered-by: BrowZer)
curl -skI --resolve secops.acme.example:443:<box-ip> https://secops.acme.example/ | grep -iE 'HTTP|x-powered-by'
# the reconciler created the route:
curl -s -H "X-API-KEY: <key>" http://127.0.0.1:9280/apisix/admin/routes | grep browzer-secops
```
Then load `https://secops.acme.example` in a browser → OpenIDX login → the app renders.

---

## Application hosts on the built-in proxy

A request whose `Host` is the host of an enabled route, and not one of
OpenIDX's own (`ACCESS_PROXY_DOMAIN`, and the hosts of `PUBLIC_BASE_URL`,
`OAUTH_ISSUER` and `APISIX_FORWARD_AUTH_URI`), is served by a chain of its own.

A name that services call each other by is never an application host: an IP
address, a single-label name (`access-service`, `localhost`, an intranet short
name), a name ending in `.svc`, `.cluster.local`, `.localhost` or
`.localdomain`, and `access-service.<namespace>` or
`<release>-access-service.<namespace>`. The access service keeps its own paths
there, a route on such a name is proxied only for the other paths, and no edge
route is generated for it. Publish an application at a dotted name of its own.

Creating or changing a route (`POST` and `PUT /api/v1/access/routes`, quick
create, bulk) refuses such a `from_url`, one of OpenIDX's own hosts included,
with 400 `from_url_refused`. A route already stored keeps working and can be
edited while it keeps its host. The publish paths (publish-app, publish and
consolidate) refuse such a public host with the same answer, unless it is the
host the application is already published on. The overlay service import does
not run this check.

The request is judged in the route's organization on every path, the
`/access/.auth/` paths included; an `X-Org-Slug` header from the client changes
nothing. A host whose route cannot be read is answered 503.

A sign-in completes only for a person of the route's organization: the
`org_id` of the access token must be the route's, or the callback answers 403,
sets no session and records `proxy_access_denied` in the route's organization.

- Every path outside `/access/.auth/` goes to the application, including
  `/api/...`, `/health`, `/metrics` and `/access/...`. The access service adds
  none of its security headers, no `Access-Control-Allow-Origin: *`, no blanket
  answer to `OPTIONS` and no per-address rate limit. The route's session,
  assignment, rules and audit apply, and so does the cross-origin write check.
  A published application admits only the people assigned to it, whatever
  `ACCESS_ASSIGNMENT_ENFORCE` says.
- A name under `ACCESS_APPS_DOMAIN` that no enabled route serves answers 404 on
  every path, `/access/.auth/` included: none of the access service's own paths
  is served there. OpenIDX's own host names (those of `ACCESS_PROXY_DOMAIN`,
  `PUBLIC_BASE_URL`, `OAUTH_ISSUER` and `APISIX_FORWARD_AUTH_URI`) keep them.
- An answer the application does not finish is not ended cleanly: the client's
  connection is broken off.
- One path has an exception: `/api/v1/access/auth/decide` carrying
  `X-Forwarded-Uri`, `X-Forwarded-Method`, `X-Original-Uri` or `X-Original-Url`
  is refused with 403, so an edge that asks forward-auth with the application's
  `Host` does not read the application's answer as an admission. Ask it at the
  access service's own host.
- Without a session, a navigation is redirected to sign in. A navigation is a
  request with `Sec-Fetch-Mode: navigate` or `Sec-Fetch-Dest: document`; from a
  browser that sends neither header, a `GET` whose `Accept` names `text/html`.
  Every other request (XHR, fetch, a WebSocket upgrade) gets 401 with the
  header `X-OpenIDX-Session-Required: true` and does not reach the application.
  A front end can reload the page when it sees that header.
- Limits. A request on an application host has no total time limit: an
  upload, an event stream or a WebSocket lasts as long as it keeps moving. A
  read of the request body, or a write to the client, that makes no progress
  for 60 seconds is cut. The wait for the application's first response header
  is 5 minutes, on the direct path and on the overlay. The listener accepts
  request headers of up to 64 KiB; the access service's own paths keep 20 KiB,
  and a request over that gets 431 there. The reverse proxies in front of the
  access service set their own limits: the lite and production nginx blocks
  and the Helm application-host Ingress accept a 1 GB body and request headers
  of 64 KiB. The APISIX edge (`apisix-edge/config.yaml`) reads request headers
  of 64 KiB per line and sets no body limit.
- Request limits. An application host allows 3000 requests per minute per
  proxy session, per service account (a service token), and per client address
  on a route that asks for no sign-in. A request over that gets 429 with
  `Retry-After`; it does not reach the application. The `/access/.auth/`
  endpoints allow 120 requests per minute per client address, and the access
  service's general per-address limit applies to them as well
  (`RATE_LIMIT_REQUESTS` per `RATE_LIMIT_WINDOW`, by default 100 per 60
  seconds, shared with the address's other requests to the access service). The
  lower of the two decides, so at the defaults it is 100, not 120. A network
  address shared by many people can reach it. The limits apply only when the
  access service's rate limiter is on (`enable_rate_limit`). A Redis error
  does not refuse a request under the application limits.
- Behind a reverse proxy, set `OIDX_TRUSTED_PROXIES` (Helm:
  `config.trustedProxies`) to the proxy's address. Without it every client has
  the proxy's address, and the per-address limits (`/access/.auth/`, the
  general limit, and the 3000 of routes without sign-in, which all such routes
  share) are one allowance for everyone.
- What a refused person sees. To a navigation (as above) the proxy answers
  its own refusals with a small page, in Turkish or English as
  `Accept-Language` asks, under the same status code as the JSON: not assigned
  to the application, a role, group, policy, posture, country, risk or step-up
  refusal, a request the cross-application barrier blocked, a route that asks
  for a reason and cannot show its form to that request, and access that has
  ended (401). The page for ended access links to sign in again and back to
  the path asked for; the others say to ask an administrator and have a
  "Sign out" button. The page names no upstream, policy, role or identifier.
  That button ends the session on this application and answers a signed-out
  page on the same host, with a link to sign in again. It does not end the
  OpenIDX single sign-on, so signing in again can use the same account.
  Every other request (XHR, fetch, API clients) gets the JSON, as does
  forward-auth. Other errors, such as 503 `access could not be verified`, are
  JSON to everyone.
- A CORS preflight carries no cookie. `cors_preflight_mode` on the route
  (set under "Browser access to this application" in the route form, or by
  the route API) says what
  happens to one:
  `refuse` (default); `proxy`, answered by the proxy for an origin on
  `cors_allowed_origins`; or `forward`, sent to the application for a listed
  origin, without identity. Origins are matched exactly and there is no
  wildcard. An `OPTIONS` that is not a preflight needs a session like any other
  request. A route with `require_auth: false` forwards everything. A published
  application's route asks for sign-in whatever its `require_auth` says.
- Response headers on an application host. The proxy changes an application's
  answer only in these ways: it adds `Strict-Transport-Security:
  max-age=31536000` on an HTTPS request (it replaces the application's own
  value); it adds `Content-Security-Policy: frame-ancestors 'self'` and
  `X-Content-Type-Options: nosniff` where the application sent none (the
  framing header is not added when the application sent `X-Frame-Options` or
  its own `frame-ancestors`); it drops a `Set-Cookie` that carries the proxy's
  session cookie name, and removes a `Domain` attribute that is wider than the
  application's host. Apart from these and the exceptions below, the headers
  are the application's, as sent. The exceptions:
  - hop-by-hop headers are not passed on (`Connection` and every header it
    lists, `Keep-Alive`, `Proxy-Authenticate` and the like; a WebSocket's 101
    keeps its headers);
  - `Date` is added when the application sent none;
  - `Content-Length` and `Transfer-Encoding` follow the proxy's own framing of
    the answer;
  - the capitalisation of header names may differ;
  - when the proxy ends a session, it adds its own `Set-Cookie` that clears its
    session cookie.

  A route turns the two additions off with `frame_ancestors_off` and
  `nosniff_off` ("Browser access to this application" in the route form, or the route
  API; default off). An
  application that serves a page to be framed by another site sets its own
  `frame-ancestors` policy, which the proxy then leaves alone.
- The proxy sends the application `X-Forwarded-Proto: https` when the browser
  connected over HTTPS, or when a trusted hop (`OIDX_TRUSTED_PROXIES`,
  `OIDX_EDGE_TRUSTED_CIDRS`) declares it. Recommended: put the edge in front of
  the service in one of those lists (its address as the access service sees it,
  in `OIDX_TRUSTED_PROXIES`; Helm: `config.trustedProxies`), then recreate the
  access service (`docker compose up -d access-service` with your compose
  files, or `helm upgrade`). Without it the application sees `http`. Sign-in
  does not depend on it: on an application host the return address takes its
  scheme from the route's `from_url`.
- Overlay routes hosted by access-service do not yet get
  `X-Forwarded-Proto` or the header rules above on the hosting hop, a second
  proxy between the overlay and the application. It removes
  `X-Forwarded-Proto`, so the application sees no scheme, and it may add a
  `Content-Type` the application did not send. A client that dials the overlay
  service directly reaches the application without the `TRACE` and upgrade
  refusals, the cookie rules or the added headers.
- On the APISIX edge (`APISIX_EDGE_ENABLED`), the reconciler routes each
  enabled application host to the access service at the address of
  `APISIX_FORWARD_AUTH_URI`, except BrowZer routes and pool-backed routes,
  which keep their own edge routes. With that setting empty, no such route is
  generated.

One database test walks this path from publishing to the kill switch and the
request barrier (`internal/access/zero_install_demonstration_testdb_test.go`);
`OPENIDX_DB_SUITE_ADMIN_URL=<PostgreSQL URL that may create databases> scripts/db-suite.sh internal/access`
runs it with the rest of the package.

## 3. Hosting mode: direct vs hop

| Use **hop** when… | Use **direct** when… |
|---|---|
| Upstream is **external** / on another host | Upstream is **local/dark** (a private address on another host, not loopback) |
| Upstream is **HTTPS** (esp. with a self-signed/expired/wrong-host cert) | Upstream presents a **browser-trusted** cert, or is plain HTTP |
| App is **Host-routed** (vhost-sensitive, IIS/.NET, etc.) | App doesn't care about the Host header |
| App has its **own external OIDC** (form_post callbacks) | Simple app, no nested OIDC |

**Why hop is the safe default:** the BrowZer runtime sends a fixed `Host: unknown`
and no SNI on overlay requests. The hop rewrites the `Host` to `secops.acme.example`
and proxies to the real upstream — and for HTTPS upstreams it uses
`proxy_ssl_verify off`, so it tolerates **any** upstream certificate state.

---

## 4. Certificates — every case

There are **two** TLS legs. Keep them separate in your head.

### Leg A — Browser ⇄ Edge (public)
Always the real **`*.acme.example` wildcard** cert, presented by:
- the **APISIX edge** on `:443`,
- the **BrowZer bootstrapper** behind it,
- the **router's WSS listener** on `:3023` (via `transport.wss.identity`).

→ **Any `*.acme.example` subdomain is automatically covered. No per-app cert, ever.**
This is why you should publish services under `*.acme.example`.

*(If you must use a non-`*.acme.example` name: add that cert to the APISIX `ssl` object
**and** the router's `transport.wss.identity` — more work; prefer `*.acme.example`.)*

### Leg B — Edge/Hop ⇄ Upstream (the backend's own cert)
This is where "**the service hasn't got a valid certificate**" matters. Pick by
the upstream's cert state:

| Upstream cert state | What to do | Why |
|---|---|---|
| **Self-signed / expired / wrong hostname / untrusted CA** | **hop mode**, `to_url=https://…` | The hop connects with `proxy_ssl_verify off` — it does **not** validate the upstream cert, so a bad cert just works. |
| **No TLS (HTTP only)** | any mode, `to_url=http://…` | No cert involved. Hop proxies `http→upstream`. |
| **Valid, browser-trusted cert** | **direct** or hop | Direct works because the browser (end-to-end WASM TLS) trusts it. |
| **Valid cert on a private address** | **direct**, `to_url=https://…` | End-to-end WASM TLS straight to the upstream. Not loopback: loopback is refused. |

**Critical rule:** for an HTTPS upstream with an **invalid** cert, use **hop**, not
direct. In **direct** mode the BrowZer WASM does end-to-end TLS and the **browser**
validates the upstream cert — an invalid one is rejected by the browser. The hop is
the layer that absorbs bad upstream certs.

**Security note:** `proxy_ssl_verify off` means the hop trusts the upstream
blindly. That's fine for internal/dark services on a trusted segment (the
zero-trust boundary is the overlay + the user's IdP auth, not the upstream TLS).
For a stricter posture, terminate the upstream's TLS properly (give the backend a
real cert and use direct, or pin the upstream CA at the hop).

### Leg C — The app's OWN login (nested OIDC, e.g. Entra)
If `secops` runs its own external IdP login with `response_mode=form_post`
(cross-site POST to `…/signin-oidc`): **do nothing special.** Once BrowZer's WSS
overlay is healthy, its service worker tunnels that callback over the overlay and
the app's session cookie stays in context. **Do NOT add an edge "OIDC bypass" for
the callback** — it routes the callback off-overlay and the session cookie won't
be seen → login loop. (`BROWZER_OIDC_CALLBACK_PATHS` is empty by default for this
reason; only set it as a fallback if the overlay genuinely can't carry the POST.)

---

## 5. Troubleshooting (symptoms seen in practice)

| Symptom | Cause | Fix |
|---|---|---|
| **502** on the app | service SDK-hosted with no `host.v1`, or proxy sent plain HTTP to a `:443` upstream | use **hop** mode; let the reconciler own hosting (don't imperatively host) |
| Redirect to **`http://unknown:<port>/…`** | upstream emitted an absolute redirect; nginx default `proxy_redirect` rewrote it using `Host: unknown` | hop config already sets `proxy_redirect off` (regenerate if hand-edited) |
| BrowZer **1007 — No WSS-Enabled Routers** | router has no `wss` edge listener | add the `wss:0.0.0.0:3023` listener (see `deployments/apisix-edge/ziti-router/`) |
| BrowZer **1016 — certificates issue** on the WSS | router WSS presented the ziti cert, not a browser-trusted one | set `transport.wss.identity` → the `*.acme.example` cert (not `alt_server_certs`) |
| App **login loop** after its own IdP login | edge OIDC `form_post` bypass set the session cookie off-overlay | leave `BROWZER_OIDC_CALLBACK_PATHS=""`; let the overlay carry the callback |
| BrowZer login bounces immediately | host's redirect_uri not on the `browzer-client` OAuth client | add `https://<host>/` to the client's redirect URIs |
| `secops.acme.example` doesn't resolve | no DNS/hosts entry | add DNS record or `/etc/hosts` |

---

## 6. What you do vs what's automatic

| You | Automatic (reconcilers/edge) |
|---|---|
| Add the proxy route + pick hosting mode | Ziti service + bind/dial/SERP policies + `host.v1` |
| Toggle OpenZiti + BrowZer | APISIX edge route `browzer-<slug>` + bootstrapper target |
| Register redirect_uri on `browzer-client` | hop nginx block (hop mode) + landing redirect |
| DNS/hosts → the box | Public `*.acme.example` TLS on edge + bootstrapper + WSS |
| (only if non-`*.acme.example`) add the app's edge cert | — |
