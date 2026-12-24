### Added
- **A route says what becomes of a CORS preflight that carries no session.**
  `cors_preflight_mode` on the route API: `refuse` (default), `proxy` (the proxy
  answers for an origin on `cors_allowed_origins`) or `forward` (a preflight
  from a listed origin reaches the application, without identity).

### Changed
- **An application's host has a handler chain of its own.** Every path outside
  `/access/.auth/` is forwarded to the application, including paths the access
  service itself serves (`/api/...`, `/health`, `/metrics`, `/access/...`).
  Responses no longer carry the access service's security headers or
  `Access-Control-Allow-Origin: *`, `OPTIONS` is no longer answered 204 for the
  application, and the general rate limit does not apply there.
- A proxied request is judged, and audited, in the route's organization on
  every path. On `/health`, `/metrics`, `/ready`, `/live` and
  `/api/v1/identity/branding` it had none, so under row security an attribute
  deny policy was not applied there; and a client's `X-Org-Slug` could name
  another organization.
- **A name under the apps domain that no application holds answers 404** on
  every path. It was answered by the access service's own routes: its API,
  health, metrics and sign-in.
- **Without a session, only a navigation is redirected to sign in.** Any other
  request gets 401 with `X-OpenIDX-Session-Required: true`.
- On the APISIX edge, application hosts without an upstream pool or BrowZer are
  routed to the access service, at startup and when a route is written or an
  application is published.
- An IP address, a single-label name, a cluster or loopback name and the access
  service's own name with its namespace are never application hosts.

### Upgrade notes
- Migration 274 adds `proxy_routes.cors_preflight_mode`, `refuse` for every
  route. A cross-origin caller whose preflight the service used to answer now
  gets 403: set `proxy` or `forward` and list its origin.
- An application that relied on the access service's security headers must send
  its own.
- A client that is not a browser and expects a 302 to sign in from a
  no-session request now gets 401, unless it sends `Accept: text/html` on a GET.
- There is no general rate limit on application hosts. Limit them at the edge
  if you need to.
- A monitor that asked for `/health` or `/metrics` on an application's host now
  reaches the application. Ask on the access service's own host.
- With `ACCESS_APPS_DOMAIN` set, a host name under it that no route serves is
  answered 404. If OpenIDX itself is reached at such a name, set it in
  `ACCESS_PROXY_DOMAIN`, `PUBLIC_BASE_URL` or `OAUTH_ISSUER`.
- A forward-auth edge must ask `/api/v1/access/auth/decide` at the access
  service's own host; on an application host it is refused.
- On the APISIX edge with `APISIX_FORWARD_AUTH_URI` set, the reconciler now
  creates an `oidx-route-<id>` route for each application host. A hand-made
  route for the same host keeps winning only if its priority is higher.
