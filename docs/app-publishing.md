# App Publishing

App Publishing lets administrators register internal web applications, auto-discover their paths and endpoints, classify each path by security level, and publish them as proxy routes with per-path authorization policies.

## Dark publish (recommended)

The shortest way to publish an internal web application, and the safest: **Overlay Network → Network resources → Publish an app** (or the link at the top of the App Publish page).

You give a name, the address people type today (for example `https://wiki.corp.example`), and the groups who may use it. One call writes, together or not at all:

- a **network resource** for that one name and port (an application of kind `network`);
- the **assignments** (the groups you picked; an assignment is the grant, so at least one is required);
- the **device-trust condition** (a trusted device is required unless you untick the box).

Nothing is opened to the internet: no proxy route, no BrowZer flag and no public host is created. The application is reachable only through the OpenIDX agent's tunnel, by the people it was assigned to. It appears in their **My Apps & Network** page with an *Open* button; people who were not given it do not see it.

What the dialog tells you after publishing is what this installation actually enforces. Two gates decide whether "only these people, from a trusted device" is true:

| Setting | When it is off |
|---|---|
| `ACCESS_ASSIGNMENT_ENFORCE` | An assignment is a catalogue entry, not a grant: every enrolled device can still reach the application. The dialog says so. |
| `POSTURE_DEVICE_TRUST_GATE` | A device that fails the security checks is still allowed in: the trusted-device setting has no effect. The dialog says so and names the gate's value. |

Turn them on with `docs/runbooks/enforce-rollout.md` before relying on a published application being private.

A name and port that is already published in the organization is refused, and an address that points at the platform itself (the controller, the routers, loopback, metadata addresses) is refused with the reason. The detailed network-resource form and the CSV import are still there for networks, CIDRs, several ports or UDP.

## Overview

Publishing an internal app through OpenIDX follows five progressive security levels:

| Level | Approach | What It Provides |
|-------|----------|-----------------|
| 1 | **Reverse Proxy + Forward Auth** | Basic proxy with per-route authentication checks |
| 2 | **APISIX Route-Level Policies** | Gateway-enforced auth, rate limiting, IP restrictions |
| 3 | **OPA Policy Engine** | Fine-grained ABAC/RBAC policies per path |
| 4 | **Proxy Routes + Auto-Discovery** | Automatic endpoint scanning with classification-based policies |
| 5 | **OpenZiti Zero-Trust** | Full zero-trust overlay network, no exposed ports |

The App Publish feature implements **Level 4** and optionally enables **Level 5** (Ziti/BrowZer) during publishing.

## How It Works

### 1. Register an Application

Provide the app name, internal target URL, and optionally an OpenAPI spec URL.

```
POST /api/v1/access/apps
{
  "name": "HR Portal",
  "target_url": "http://hr-app:8080",
  "spec_url": "http://hr-app:8080/openapi.json",
  "description": "Employee management system"
}
```

The target and the specification URL are checked when they are saved: a loopback,
link-local or reserved address, or one of the platform's own addresses, is refused
with `400 target_refused`, and so is a name the access service cannot resolve. A
private address is accepted. An IPv6 address with a zone id is refused.

The platform's own addresses are those of the services the access service is
configured to dial, this host, the routers and controller, and the hosts named in
`PUBLISH_PLATFORM_HOSTS`. That last list covers the rest of the install's
services: the compose files and the Helm chart set it. The demonstration
applications (`demo-app`, `simple-web`) are left off it, so they can be
published. See the publish row in
[THREAT-MODEL.md](THREAT-MODEL.md).

### 2. Run Discovery

Discovery scans the target application using four strategies (in order):

1. **OpenAPI/Swagger** - Parses `spec_url` or probes well-known spec paths (`/openapi.json`, `/swagger.json`, `/api-docs`, etc.)
2. **Common Path Probing** - Sends HEAD requests to ~20 well-known paths (`/admin`, `/api`, `/health`, `/login`, `/settings`, `/dashboard`, `/docs`, `/metrics`, `/graphql`, etc.)
3. **Sitemap/robots.txt** - Parses `/sitemap.xml` and `/robots.txt` for additional paths
4. **HTML Link Crawl** - Extracts same-host `<a href>` links from the root page (max depth 1)

```
POST /api/v1/access/apps/{id}/discover
```

Discovery runs asynchronously. Poll the app or paths endpoint to track progress.

### 3. Review Classifications

Each discovered path is auto-classified into one of four security levels:

| Classification | Path Patterns | Default Policy |
|---------------|--------------|----------------|
| **Critical** | `/admin*`, `/settings*`, `/system*`, any `DELETE` | Auth required, admin role, device trust |
| **Sensitive** | `/api/*/users`, `/api/*/keys`, `/api/*/tokens`, `/api/*/secrets` | Auth required, admin role |
| **Protected** | Everything else (default) | Auth required, any authenticated user |
| **Public** | `/`, `/health*`, `/login`, `/docs*`, `/static*`, `/assets*`, `/favicon.ico`, `/robots.txt` | No auth required |

Classifications can be overridden manually. Manual overrides are preserved when re-running discovery.

### 4. Publish as Proxy Routes

Select paths and publish them. Each path becomes a proxy route with authorization policies based on its classification:

```
POST /api/v1/access/apps/{id}/publish
{
  "path_ids": ["uuid1", "uuid2"],
  "enable_ziti": false,
  "enable_browzer": false
}
```

Options:
- **enable_ziti** - Create OpenZiti service for zero-trust network overlay
- **enable_browzer** - Enable BrowZer for clientless browser access

## Admin Console Guide

### Navigating to App Publish

1. Log in as an admin
2. In the sidebar, under **Network & Access**, click **App Publish**

### Registering an App

1. Click **Register App**
2. Fill in the form:
   - **Name** - Display name for the application
   - **Target URL** - Internal URL where the app is running (e.g., `http://internal-app:8080`)
   - **OpenAPI Spec URL** (optional) - URL to an OpenAPI/Swagger spec for better discovery
   - **Description** (optional) - What the app does
3. Click **Register**

### Running Discovery

1. On the **Apps** tab, find your app card
2. Click **Discover** to start scanning
3. The card shows a spinning indicator while discovery runs
4. Once complete, the card shows how many paths were found and which strategies succeeded

### Reviewing and Editing Classifications

1. Click **Paths** on an app card (or switch to the **Discovered Paths** tab)
2. The summary cards show counts per classification: Critical, Sensitive, Protected, Public
3. Use the search box to filter by path name
4. Use the classification dropdown to filter by security level
5. **To change a classification**: Use the inline dropdown in the Classification column
   - Select a different level (Critical, Sensitive, Protected, Public)
   - The change is saved immediately and marked as a manual override
   - Manual overrides are preserved when re-running discovery

### Publishing Paths

1. On the Discovered Paths tab, select paths using the checkboxes
2. Click **Publish Selected (N)**
3. In the confirmation dialog:
   - Optionally enable **OpenZiti** for zero-trust overlay networking
   - Optionally enable **BrowZer** for clientless browser access
4. Click **Publish**
5. Published paths appear on the **Published** tab with links to their proxy routes

### Viewing Published Routes

1. Switch to the **Published** tab
2. Each row shows the path, methods, classification, auth policy, and a link to the proxy route
3. Click **View Route** to navigate to the Proxy Routes page for further configuration

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/access/apps` | List registered apps |
| `POST` | `/api/v1/access/apps` | Register a new app |
| `GET` | `/api/v1/access/apps/:id` | Get app details |
| `DELETE` | `/api/v1/access/apps/:id` | Delete an app and its paths, and unpublish it |
| `POST` | `/api/v1/access/apps/:id/discover` | Start async discovery |
| `GET` | `/api/v1/access/apps/:id/paths` | List discovered paths |
| `PUT` | `/api/v1/access/apps/:id/paths/:pathId` | Update path classification |
| `POST` | `/api/v1/access/apps/:id/publish` | Publish selected paths as routes |

## Policy Examples

### Critical Path (admin + device trust)
```json
{
  "require_auth": true,
  "allowed_roles": ["admin"],
  "require_device_trust": true
}
```

### Sensitive Path (admin only)
```json
{
  "require_auth": true,
  "allowed_roles": ["admin"]
}
```

### Protected Path (any authenticated user)
```json
{
  "require_auth": true,
  "allowed_roles": []
}
```

### Public Path (no auth)
```json
{
  "require_auth": false,
  "allowed_roles": []
}
```

This is what discovery records for a path it classifies as public. Publishing does
not serve the path without sign-in: a published application always asks for it.

## Custom-Domain TLS Edge (reverse-proxy deployment)

When you front a published app with its own hostname and a real certificate
(e.g. `netgraph.acme.example` → an internal app on `:8088`), put a TLS-terminating
reverse proxy in front of the access service. The access service
(`handleProxy`) matches the route by `Host`, enforces the auth gate, then
proxies to the internal target. The edge only terminates TLS and forwards.

The following nginx config is the reference for that deployment. The OpenIDX
admin console + APIs and the published app are served from the same nginx, each
on its own `server` block / cert.

```nginx
# --- Published internal app on its own hostname + real cert ---
# TLS-terminate here; forward everything to the access service, which gates
# auth (redirect to the OpenIDX login) and proxies to the internal target.
server {
  listen 443 ssl;
  server_name netgraph.acme.example;

  ssl_certificate     /etc/nginx/tls/fullchain.pem;
  ssl_certificate_key /etc/nginx/tls/privkey.pem;

  # If the app serves its UI under a sub-path (e.g. /ui/), redirect the bare
  # root so visitors hitting the plain hostname land on the app instead of the
  # upstream's own 404. The target is still behind the auth gate.
  location = / { return 302 /ui/; }

  location / {
    proxy_pass http://127.0.0.1:8007;   # access service
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;   # REQUIRED — see gotchas
    proxy_set_header X-Forwarded-Host  $host;
    proxy_http_version 1.1;
    proxy_read_timeout 60s;
  }
}

# Upgrade plain HTTP to HTTPS for the published host.
server {
  listen 80;
  server_name netgraph.acme.example;
  return 301 https://$host$request_uri;
}
```

### Gotchas (each of these was a real bug)

1. **Keep `X-Forwarded-Proto https`, and trust the edge.** On a host an enabled
   route serves, the OAuth callback (`/access/.auth/callback`) takes its scheme
   from the route's `from_url` and reads no header. On OpenIDX's own host (path
   routes) it is `https` when the connection is TLS or the header says `https`,
   else `http`, which will not match a registered HTTPS address. (Code:
   `callbackScheme()` in `internal/access/callback_scheme.go`.)
   The application itself receives the scheme the edge declared only when the
   edge's address is trusted: list it in `OIDX_TRUSTED_PROXIES` or
   `OIDX_EDGE_TRUSTED_CIDRS`. Otherwise the application sees `http`. (Code:
   `clientScheme()` in `internal/access/proxy_headers.go`.)

2. **Set `preserve_host = true` on the proxy route** when the upstream emits
   absolute redirects (trailing-slash normalization, login bounces, etc.).
   With `preserve_host = false` the access service sends the *upstream's* own
   host, so the app echoes its internal address (e.g.
   `http://10.0.0.5:8088/ui/`) in `Location` and the user leaks off the public
   hostname. Toggle it on the Proxy Routes page or
   `UPDATE proxy_routes SET preserve_host = true WHERE host = '<host>'`.

3. **Redirect the bare root** (`location = / { return 302 /ui/; }`) when the app
   serves its UI under a sub-path — the upstream root often 404s. The redirect
   target stays behind the auth gate, so nothing is exposed unauthenticated.
4. **The proxy refuses `TRACE` and `CONNECT` (405), and any protocol upgrade
   other than `Upgrade: websocket` (403), before the application is reached.**
   Every other method is carried.

### Registering the public callback / redirect URI

Sign-in on a published host returns to `https://<host>/access/.auth/callback`,
and `/oauth/authorize` accepts it only if the `access-proxy` OAuth client holds
it **and** the host is served: one of OpenIDX's own hosts, or the host of an
enabled proxy route of the signing-in person's organization. An address works
only while an enabled route serves its host; after the route is disabled,
deleted or moved, the entry may stay on the client but no code is issued to it
and none is exchanged. An `http` address needs a route whose `from_url` is
`http`. (Code: `internal/oauth/access_proxy_return.go`.) Registration is
automatic for:

- the publish actions (App Publish), and
- a route saved through the route API (create, update, quick create, bulk) that
  is enabled and has `require_auth` on. The address is the host as the proxy
  matches it, with the port only where `from_url` names one other than the
  scheme's own.

A published application always asks for sign-in: its route does so whatever its
`require_auth` says, `PUT /api/v1/access/routes/{id}` with `require_auth: false`
on it answers 400, and publishing it again writes `require_auth` on. To serve
something without sign-in, unpublish the application, or make a separate route by
hand for it. System Health names a published route still stored with sign-in off.

Nothing is added for a route that is disabled or asks for no sign-in, or for a
path route on one of OpenIDX's own hosts. If the address cannot be written, the
route is still saved and the answer carries `warning` (`warnings` for bulk); a
publish action says so in its `message`. Only a plain host name (letters,
digits, hyphens, dots, an optional port) is written.

Deleting a route, or moving it to another host, leaves the old address on the
client. It no longer receives sign-ins unless an enabled route serves the host
again.

By hand:

- a route written by anything else (the database, discovery imports) needs
  `https://<host>/access/.auth/callback` added to `access-proxy`, or saving it
  once through the route API;
- nothing adds addresses to the `admin-console` client. It matters only if the
  host serves the OpenIDX console itself, which signs in with that client and
  returns to `https://<host>/login`.

## One-Click Publishing (launcher tiles + wildcard subdomains)

For a "click a tile, the app opens" experience, an app can be published as a
**one-click app**: it gets its own subdomain under a shared wildcard domain, a
single wildcard TLS cert covers every app, and a launcher tile is auto-created
for it — no per-app proxy config. The tile is for the people an administrator
assigns to the app: nobody is assigned when the app is published, so nobody can
open it until one is (see the assign step below).

### How it works

`POST /api/v1/access/apps/:id/publish-app` (the **Publish App** button on the
App Publish page) does four things in one step:

1. Creates a single **host-level proxy route** (`from_url = https://<host>`,
   `to_url = <target_url>`, `require_auth=true`, `preserve_host=true`).
2. Creates, in the same transaction as the route, a row in `applications`
   linked to it, with `base_url = https://<host><landing_path>`. The launcher
   reads it. Nobody is assigned: an administrator assigns people or groups to
   the application (Applications page, or Manage Access on the route) before
   they can open it. A route with no assignee admits nobody, on every install:
   `ACCESS_ASSIGNMENT_ENFORCE` does not apply to a published application. The
   route's `allowed_roles` and `allowed_groups` do not narrow it either; its
   assignments and access conditions decide. With the flag off the route's own
   device-trust, country and risk conditions bind as well as the
   application's; with it on, an application that declares access conditions
   stands in for them.
3. Appends `https://<host>/access/.auth/callback` to the `access-proxy` OAuth
   client's redirect URIs — so SSO round-trips without a manual OAuth edit.
4. Records `public_host` + `landing_path` on `published_apps`.

Request body (all optional):

```json
{
  "public_host": "netgraph.apps.example.com", // the full host name, used as given
  "landing_path": "/ui/",             // where the tile opens (default "/")
  "preserve_host": true               // default true
}
```

Without `public_host`, the server builds one from the application's name and
`ACCESS_APPS_DOMAIN` (e.g. `apps.example.com` → `netgraph.apps.example.com`).
The name gives one label: its letters and digits in lower case, common accented
Latin letters spelled plainly, and every run of anything else as one hyphen
(`Müşteri Portalı` → `musteri-portali`). A name with no such letter or digit
builds no host, and the publish asks for one. A
value you give is not completed: a bare label such as `netgraph` is refused.
Every publish path takes a host name with an optional port and nothing else: a
value with a path, a query, a user name or a space is refused with 400
`from_url_refused`, and nothing is stored.

### Publishing again

An application has one host route, remembered on the route. Publishing it again
(`publish-app`, `publish` or `consolidate`) updates that route and its
application in place. The route id, the application id, the assignments and the
route's own settings (roles, groups, policies, posture checks, device trust,
countries, risk score, timeouts, CORS, custom headers, enabled) stay. The
publish writes the name, the description, the target, the `Host` header choice
and the launcher link; a field the request leaves out keeps its value. On a new
host the same route moves there, and the old host is no longer served by it.

`consolidate` merges an app's per-path routes into one. It keeps the route that
serves the host and deletes the others, and answers 409, changing nothing, when
a route it would delete has an assignment or a restriction (a justification
requirement included) the kept one does not have. The kept route asks for
sign-in, as every published route does.

Deleting a published app unpublishes it. The routes published for it are removed,
each with its application, its assignments and its Ziti overlay service, so its
host stops opening it and can be published again. The answer lists the removed
routes. A route that no publish made, on the same or another host, is left.

Editing a published route under Proxy Routes keeps its application's enabled
state: a disabled application stays disabled. If the application was deleted,
saving the route creates it again, linked to the route, with nobody assigned.

Enabling BrowZer on a Ziti service (`POST /api/v1/access/ziti/browzer/services/:id/enable`)
with a path or a domain replaces the service's BrowZer route. It answers 409,
changing nothing, when a route it would delete is a published application's or
carries assignments or restrictions; change that route through publishing.
Disabling BrowZer on the service, and deleting the Ziti service
(`DELETE /api/v1/access/ziti/services/:id`), delete the same routes and are
refused the same way.

A host is served by one enabled route in the whole installation. Publishing
onto a host that another enabled route serves -- another organization's, or a
route of your own other than the app's -- is refused with 409 before anything
changes; another organization's route is not named.

### Wildcard edge (one cert for every app)

Point the wildcard domain at the gateway and terminate TLS with a **single
wildcard cert** that forwards everything to the access service. With a real
wildcard cert for your apex (e.g. a GlobalSign `*.acme.example`), apps live directly
at `<slug>.acme.example` with no browser warning and no per-app cert:

```nginx
server {
  listen 443 ssl;
  server_name *.acme.example;                       # one block covers every published app
  ssl_certificate     /etc/nginx/tls/fullchain.pem;   # real *.acme.example wildcard
  ssl_certificate_key /etc/nginx/tls/privkey.pem;
  location / {
    proxy_pass http://127.0.0.1:8007;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-Proto https;   # REQUIRED (callback scheme)
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Host  $host;
    proxy_http_version 1.1;
  }
}
server { listen 80; server_name *.acme.example; return 301 https://$host$request_uri; }
```

Exact-match server blocks (e.g. `openidx.acme.example` for the admin console) win
over this wildcard, so the console and any host with its own block are
unaffected. Set `ACCESS_APPS_DOMAIN=acme.example` on the access service so a bare
label resolves to `<slug>.acme.example`.

No real wildcard cert? Generate a self-signed one for a dedicated apps subdomain
and trust it once on each client:

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 825 -keyout key.pem -out cert.pem \
  -subj "/CN=apps.example.com" -addext "subjectAltName=DNS:*.apps.example.com"
```

### Notes

- **DNS/hosts is still per-app.** `/etc/hosts` has no wildcard — add a line per
  app (`<SERVER_IP> netgraph.apps.acme.example`) or run a wildcard DNS / dnsmasq.
  The wildcard *cert* removes per-app trust friction, not per-app name
  resolution.
- **`landing_path`** handles apps whose UI isn't at `/` (e.g. netgraph at
  `/ui/`) without a per-app nginx redirect — the tile just opens the right path.
- Adding a new app needs **no nginx change** — the `*.apps.acme.example` block and
  the access service's DB-driven host matching cover it.

## Architecture

```
┌──────────────┐     ┌─────────────────┐     ┌──────────────────┐
│ Admin Console │────>│  Access Service  │────>│  Target App      │
│ (app-publish) │     │  /api/v1/access  │     │  (internal)      │
└──────────────┘     │  /apps/*         │     └──────────────────┘
                     │                  │              │
                     │  Discovery Engine│<─────────────┘
                     │  - OpenAPI parse │     HTTP probes
                     │  - Path probing  │
                     │  - Sitemap parse │
                     │  - HTML crawl    │
                     │                  │
                     │  Classification  │
                     │  Engine          │
                     │                  │
                     │  Publish Handler │──────> proxy_routes table
                     │  (creates routes)│──────> Ziti/BrowZer (optional)
                     └─────────────────┘
```
