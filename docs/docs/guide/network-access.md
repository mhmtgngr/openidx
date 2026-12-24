# Zero Trust Network (ZTNA)

OpenIDX's network plane makes internal services **dark**: they listen on no
public port anywhere. Reach happens over an [OpenZiti](https://openziti.io)
overlay, and only for identities the platform has synced there — so "on the
network" stops being a thing anyone is; you are only ever *on a service you
were granted*.

## The pieces

| Piece | What it is |
|---|---|
| **Ziti controller + router** | The overlay's brain and data plane, deployed with the stack |
| **Connector** | A small outbound-only service on a server inside a private network that publishes the apps behind it — see the [Connectors guide](connectors.md) |
| **Identity** | Every enabled OpenIDX user is mirrored to a Ziti identity by a 30-second sync; group memberships become identity attributes |
| **Service** | A dark endpoint (an internal web app, an SSH box, a database) registered on the overlay |
| **Dial policy** | Who may open circuits to which services — derived from OpenIDX state by a desired-state reconciler |
| **Endpoint agent** | Windows (signed) and Android clients that enroll a device, report **posture** (disk encryption, screen lock, EDR…), and tunnel |
| **BrowZer** | Clientless browser access for web apps — no agent install |

## How a user reaches something

1. They sign in and open **My Apps & Network** — one page showing their
   apps and what the network will actually let them reach (the listing is
   built from enforced state, not wishful catalogues).
2. Web apps open via BrowZer or the published route; native/TCP targets go
   through the enrolled agent.
3. The Ziti controller admits the circuit only if the identity's
   attributes satisfy the service's dial policy — including posture
   requirements like `#device-trusted`.
4. Disable the user (or fire the kill switch) and their edge and API
   sessions are deleted on the controller: live circuits die, not just
   future ones.

## Cutting someone's access to published applications

An application session on the access proxy lasts 12 hours, or the route's
`absolute_timeout` when that is shorter, unless something ends it first. When it
ends, its open connections (WebSockets, event streams, downloads) close within 5
seconds.

The sign-in an application session comes from has an idle timeout of its own
(`security.idle_timeout`, 30 minutes unless set). Requests through the proxy,
and what a person sends on a WebSocket or in an upload, count as use of it; what
an application sends on its own does not. A sign-in left unused for that long
ends, with the application sessions signed in from it.

| Action | What ends |
|---|---|
| **Kill switch** on the user | Every application session and connection of the user, with their other access |
| Disabling or deleting the user, or removing one of their roles or groups | Every application session and connection of the user |
| **Revoke all sessions** of a user (Sessions page) | Every application session and connection of the user, and the access tokens they hold |
| Revoking or terminating one session (Sessions page, user profile) | The application sessions signed in from that session, and their connections. Sessions from the user's other sign-ins stay |
| Revoking a device | The application sessions signed in from a sign-in whose refresh token belongs to that device. A browser sign-in on the same machine is not one: revoke the user's sessions as well |
| Revoking an application session (`DELETE /api/v1/access/sessions/{id}`) | That application session |
| The user signs out of the application | That application session. The OpenIDX sign-in stays open |
| The user signs out of OpenIDX, or the sign-in is ended by a session timeout or the concurrent-session limit | The application sessions signed in from the sign-ins that ended |

The proxy reads the revocation state on every signed-in request: while that
store cannot be read, such requests are answered `503` and open connections
close. Connections on a pool-backed route, whose data path is the APISIX edge,
are not closed by the proxy.

## Publishing a service (admin)

Console → **App Publish**: register the internal app, tick "expose over the
zero-trust network", and the reconciler provisions the Ziti service, bind
config, and dial policy. Manual **Add a resource** gives you explicit
`dial_roles` control. After the access-convergence rollout, an app-backed
service's dial policy is scoped to the users **assigned** the application —
assignment is the grant; the overlay enforces it.

Verification matters more than intention: the repo ships `tools/darkprobe`,
which proves a dark service is reachable by an authorized identity **and
not** by an unauthorized one — run it after publishing anything sensitive.

## Device posture checks

A posture check is one of two kinds, and the platform tells them apart by
its type:

- **Ziti posture checks** (`OS`, `Domain`, `MFA`, `Process`, `MAC`) are
  objects on the OpenZiti controller, which evaluates them when an identity
  dials a service. Console → **Ziti Network → Security → Posture Checks**.
- **Device agent checks** are run by the OpenIDX agents on the device. Their
  results set the device's compliance: a failing **critical** check makes it
  non-compliant, a failing **high** one starts its grace period, **medium**
  raises an alert and **low** only lowers the score. With
  `POSTURE_DEVICE_TRUST_GATE=enforce`, a compliant device earns the
  `device-trusted` overlay attribute. Console → **Agent Fleet → Device agent
  checks**.

An agent is sent only the agent checks, and only those scoped to its
platform (or to none). Nothing an agent runs is written to the controller.
When no agent check is configured, agents run three built-in defaults
(`os_version`, `disk_encryption`, `process_running`) that carry no severity,
so they can never start a grace period or make a device non-compliant.

| Check | Runs on | Params |
|---|---|---|
| `os_version` | windows, macos, linux, android | `min_version`: numbers and dots, such as `10.0.19045` |
| `agent_version` | windows, macos, linux, android, ios | `min_version`: numbers and dots |
| `patch_level` | windows, macos, linux, android | `max_days`: whole number, 1 to 3650 (agent default 30) |
| `process_running` | linux | `processes`: list of process names, 1 to 64, required |
| `disk_encryption` | windows, macos, linux, android | none |
| `screen_lock` | windows, macos, linux, android | none |
| `firewall` | windows, macos, linux | none |
| `antivirus` | windows, macos, linux | none |
| `domain_joined` | windows, macos, linux | none |
| `integrity` | linux | none |
| `play_integrity` | android | `require_meets_basic_integrity`, `require_meets_device_integrity`, `require_meets_strong_integrity`, `require_play_recognized`: true or false, judged by the server against Google's verdict |
| `enterprise_managed` | android | none |
| `developer_options` | android | none |
| `unknown_sources` | android | none |
| `accessibility_audit` | android | none |

The desktop agent reads the params. The Android agent runs `os_version`,
`patch_level` and the others with its own built-in thresholds.

The server refuses an agent check that does not fit this table, with a
`code` saying why: `unknown_check_type`, `invalid_name`, `invalid_severity`
(it must be `low`, `medium`, `high` or `critical`), `invalid_platform`,
`platform_not_supported` (a platform the check cannot run on, such as
`process_running` on windows), `unknown_param`, `missing_param` or
`invalid_param`. A check cannot change between the two kinds; delete it and
create the other. The table lives in
`internal/access/posturevocab/posturevocab.go`, and CI
(`tools/posturevocab`) fails when it stops matching what the agents
implement.

## Asking why before an application opens

On a sensitive web application, an administrator can require a reason
before it opens: Console → **Proxy Routes** → the route's menu → **Ask why
before opening** (`PUT /api/v1/access/routes/{id}/justification`, audited as
`proxy_route_justification_set`).

The access decision runs first, unchanged; someone it refuses never sees
the question. A person it admits is sent, on their first page load in that
browser session, to a short form on the application's own host. Their
reason (10 to 500 characters) is written to the audit log as
`proxy.access_justified` with their name and the route, and only then does
the application open. The answer holds for that proxy session for the
route's time (480 minutes by default, 5 to 1440). Another browser session,
even the same person's, is asked again.

Limits, stated plainly:

- **A reason, not an approval.** Nobody checks the reason before the
  application opens; it is a record to review later. Approval before access
  is a separate piece of work.
- **People in a browser.** An API call made with the route's session and no
  reason on record is refused with `justification_required`: there is no
  browser session to remember the answer on. An OpenIDX access token presented
  as `Authorization: Bearer` is not a session on an application's hostname at
  all: a request that carries one and no session of the route is refused with
  `401` and `credential_not_for_route`.

## Service tokens: a machine reaching a web application

A script, a CI job or another service can reach a proxied web application
without a person signing in, with the API key of a **service account**
(created under Service Accounts; the key is shown once, stored hashed, and
can expire or be revoked). The route must name the account:
`POST /api/v1/access/routes/{id}/service-accounts` with its
`service_account_id` (audited as `proxy_route_service_account_admitted`;
remove with `DELETE .../service-accounts/{sa}`). The caller then sends
`Authorization: Bearer oidx_...`. An OpenIDX access token is not accepted
there, only a service account's key.

What the application sees: `X-Forwarded-User: service-account:<id>` and
`X-Forwarded-Roles: service_account`, written by the proxy. The key itself is
never forwarded. Every request is audited as `proxy_access_allowed` or
`proxy_access_denied` with the service account and, for a refusal, why
(`service_token_not_admitted`, `service_token_inactive`, ...).

Limits, stated plainly:

- **Only routes a machine can satisfy.** A route that needs a person (an
  application with assigned people, a reason, a trusted device, posture
  checks, governance or inline policies, a country fence, a risk ceiling,
  roles or groups) never admits a service token, and the API refuses to
  name one on it (409 `route_needs_a_person`).
- **One organization.** A key reaches only its own organization's routes.
- **mTLS** client certificates are not supported yet.

## Going fully dark

The platform can take its own API off the public internet: services bind
loopback-only and are reached over the overlay, with only the Tier-0
bootstrap surface (login/JWKS, enrollment) and the console public. A
`DARK_MODE_TIER*` flag plus a bind guard make it impossible for a "dark"
service to silently stay public.

## Going deeper

- [How network access works](https://github.com/mhmtgngr/openidx/blob/main/docs/how-network-access-works.md) — UI concepts mapped to Ziti objects, plus a diagnostic chain for "why can't I reach X"
- [Zero-trust architecture](https://github.com/mhmtgngr/openidx/blob/main/docs/zero-trust-architecture.md) — the five access paths and the fail-closed evaluation pipeline
- [Publishing a service](https://github.com/mhmtgngr/openidx/blob/main/docs/PUBLISHING_A_SERVICE.md) — the full admin walkthrough
- [Going dark runbook](https://github.com/mhmtgngr/openidx/blob/main/docs/GOING_DARK_RUNBOOK.md) — taking the API off the public internet
- [Easy Ziti deployment](https://github.com/mhmtgngr/openidx/blob/main/docs/ZITI_EASY_DEPLOYMENT.md) and [Ziti HA deployment](https://github.com/mhmtgngr/openidx/blob/main/docs/ZITI_HA_DEPLOYMENT.md)
