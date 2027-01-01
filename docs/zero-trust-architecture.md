# Zero Trust Access Architecture

This is the map of how OpenIDX enforces zero-trust access: where OpenZiti,
BrowZer, the HTTP proxy, posture, risk and device-trust each fit, and the order
in which a request is evaluated. The **Zero Trust Access** admin page
(`/zero-trust`) is the single pane over everything described here.

## The access spine: `proxy_routes`

Every protected resource is a row in `proxy_routes`. The row carries both **how
it is reached** (the access method) and **the controls guarding it** (the
zero-trust policy). The access service (`internal/access`) matches an inbound
request to a route by Host (`findRouteByHost`, `service.go:2044`), evaluates the
policy, then forwards over the chosen method.

## The five access paths

| # | Path | Enabled by | Where in code |
|---|------|-----------|---------------|
| 1 | **HTTP reverse proxy** (default) | always, for `route_type=http` | `handleProxy` (`service.go:1450`) |
| 2 | **OpenZiti overlay** | `ziti_enabled` + `ziti_service_name` | transport swap in `handleProxy` (~`service.go:1549`); `ziti.go` |
| 3 | **BrowZer** (clientless, browser→Ziti) | `browzer_enabled` (requires Ziti) | `ziti_browzer.go`, `ziti_browzer_handlers.go` |
| 4 | **Guacamole** (RDP/VNC/SSH gateway) | `guacamole_connection_id` / `route_type` | `feature_manager.go` (FeatureGuacamole) |
| 5 | **Forward-auth decision** (for external proxies like APISIX) | `POST /api/v1/access/auth/decide` | `context_evaluator.go` |

All five share the **same evaluation pipeline** below — the method only changes
how bytes are carried after a request is allowed. Methods 2–4 are toggled per
route via the Feature Manager (`EnableFeature`/`DisableFeature`,
`feature_manager.go:123`) and tracked in `service_features`.

## The evaluation pipeline (fail-closed)

`evaluateAccessContext` (`context_evaluator.go:105`) runs after
`buildAccessContext` (`context_evaluator.go:44`) gathers IP geo/threat, device
trust and posture. Order, each step short-circuits to DENY or adds risk:

1. **IP threat hard-block** — `ip_threat_list` active → DENY (risk 100).
2. **Geo-fence** — `allowed_countries` set and client country not in it → DENY. The country comes from `GEOIP_SERVICE_URL`; with no service, or for a private or loopback address, the condition is not judged. With the service set, a public address whose country cannot be read is refused (an allow list fails closed). The last country read for an address is used while the service fails, and continuous verification keeps a session whose country it cannot read.
3. **User-agent pinning** — major UA change → +risk.
4. **Device trust** — `require_device_trust` and session not trusted → DENY (step-up).
5. **Posture** — `posture_check_ids`; posture score below threshold → +risk / DENY.
6. **Risk cap** — accumulated `risk_score` > `max_risk_score` → DENY (step-up).
7. **Inline policy DSL** — `inline_policy` evaluated against the request context → DENY if false. A rule reads `user.email`, `user.roles`, `request.ip`, `device.trusted`, `device.posture_score`, `time.hour`, `geo.country`, `session.risk_score`, `request.method` and `request.path`. The last two are the method and request-target of the request being decided, query string included, as sent: on the built-in proxy they are the request the proxy carries, and under forward-auth they are the edge's `X-Forwarded-Method` and `X-Forwarded-Uri`. A live request that does not state them is refused by a rule that reads them. The target is not normalised: a rule is judged on it as sent, so write a path rule as an anchored pattern, and see *Path rules and spellings* below for what is refused before the rule is read.

The inline policy is judged on every request the proxy would forward, on the
built-in proxy and under forward-auth, whether or not anyone is signed in. On a
route with `require_auth` off, and on a CORS preflight forwarded without a
session, the person's inputs are empty (no user, no roles), so a rule that needs
a person refuses with 403; nobody is sent to sign in. A rule that only excludes
a person (`user.email != "..."`) admits such a request. A pool-backed route,
which APISIX serves from the pool, carries the `forward-auth` plugin when it has
a rule, with or without sign-in; with no `APISIX_FORWARD_AUTH_URI` it is not
rendered. The built-in proxy
judges a forwarded preflight on the method it asks for
(`Access-Control-Request-Method`) and forwards it with no body and no header of
the page's own; under forward-auth the edge states only `OPTIONS`, and that is
what is judged. The other controls of this list, and the role and group gate,
are not applied where there is no session.

### Path rules and spellings

An application decodes and normalises the path it receives, and the rule is
matched against the path as sent. So on a route whose rule reads `request.path`,
a request whose path could be read as a different one is refused before the rule
is judged: 403 with the code `ambiguous_path` (a page for a browser navigation on
the built-in proxy), on the built-in proxy and under forward-auth alike
(`internal/access/path_ambiguity.go`). The built-in proxy checks the target as the
client wrote it as well as the one it carries on. Refused in the path, the part
before `?`:

- a `.` or `..` segment, or an empty one (`//`; a trailing `/` is fine);
- a backslash or `%5C`, an encoded slash `%2F`, and `%00`;
- an encoded letter, digit, `-`, `.`, `_` or `~` (`%61` for `a`, `%2E` for `.`);
- `;` or `%3B`: servlet containers drop a `;` path parameter from the segment,
  so `/admin;x` is `/admin` to them;
- a percent-encoded `%` followed by two hex digits (`%2561`), and a malformed
  escape;
- a space, a control character, `#`, or a target that does not begin with `/`.

The query string is not inspected. A route whose rule does not read the path is
not affected. Other encodings, such as `%20` or the bytes of a non-ASCII letter,
pass and reach the rule as written: the hex digits may be in either case, a
rule that names a reserved character such as `@` or `:` does not match its
encoded form (`%40`, `%3A`), and matching is case-sensitive, so write `(?i)`
where the application ignores case. Write path rules on plain path segments
where you can.

Continuous verification (`continuous_verify.go`) re-checks live sessions and can
flag step-up mid-session. It has no request, so it skips an inline policy rule
that reads `request.method` or `request.path` (every request judges that rule);
the route's other conditions are still judged.

## Where each control lives

| Control | DB column (`proxy_routes`) | Evaluator step |
|--------|----------------------------|----------------|
| Require login | `require_auth` | session resolve (pre-pipeline) |
| Role/group gate | `allowed_roles`, `allowed_groups` | role check in `handleProxy` |
| Geo-fence | `allowed_countries` | step 2 |
| Device trust | `require_device_trust` | step 4 |
| Posture | `posture_check_ids` | step 5 |
| Risk cap | `max_risk_score` | step 6 |
| Custom logic | `inline_policy` | step 7 |
| Re-verify cadence | `reverify_interval` | continuous verify |

## Request path

```
Client ──HTTPS──> nginx / APISIX (TLS terminate, X-Forwarded-Proto, geo headers)
                      │
                      ▼
              access service · handleProxy (service.go:1450)
                      │  findRouteByHost (service.go:2044)
                      ▼
              session resolve (route cookie / service token)
                      │  none? → OAuth PKCE login at /access/.auth/login
                      ▼
              buildAccessContext (context_evaluator.go:44)
                 geo · IP-threat · device-trust · posture (via Ziti)
                      ▼
              evaluateAccessContext (context_evaluator.go:105)
                 IP → geo → UA → device → posture → risk-cap → inline-policy
                      │ allow
        ┌─────────────┼───────────────┬───────────────────┐
        ▼             ▼               ▼                   ▼
   route_type=http  ziti_enabled   browzer_enabled    guacamole_connection_id
   reverse proxy    Ziti transport  BrowZer bootstrap  Guacamole gateway
   → to_url         → overlay       → clientless       → RDP/VNC/SSH
```

## The unified view

`GET /api/v1/access/overview` (`overview_handler.go`) aggregates, per org, every
route with its derived access methods, the policy summary, live session count and
feature health, plus rollup counts and OpenZiti control-plane status. The
`/zero-trust` page renders this as three lenses:

- **Resources** — the spine: resource × methods × controls × sessions × health, with
  inline Ziti/BrowZer toggles (reusing `POST /services/:id/features/{ziti,browzer}/{enable,disable}`).
- **Live Access** — active sessions (`GET /sessions`) + recent allow/deny (`GET /audit/unified`).
- **Coverage Gaps** — resources missing auth / device-trust / posture / risk cap, to harden.

Deep edits stay on the dedicated pages (Proxy Routes, Ziti Network, App Publish,
Devices); the overview links out to them.
