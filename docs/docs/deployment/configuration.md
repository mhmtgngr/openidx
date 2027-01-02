# Configuration Reference

Every environment variable on this page is bound by
`internal/common/config.bindEnvVars` or read directly by a service, and
`tools/deadconfig` fails the build if this page names one that is not. That gate
exists because this page once listed 63 settings the product had no binding for
— `PASSWORD_MIN_LENGTH`, the four `OAUTH_*_TTL`, `RATE_LIMIT_RPS`,
`MAX_SESSIONS_PER_USER` and the rest — so an operator could set them, see
nothing change, and have no way to tell. One was even misspelled
(`MFA_WEBARUTHN_ENABLED`), which is the clearest possible evidence that nobody
had ever tried it.

Settings that are real but are **not** environment variables are listed under
[Where the other settings live](#where-the-other-settings-live) rather than
omitted, because "it isn't here" is what sent people looking for an environment
variable in the first place.

## How configuration is loaded

1. **Defaults** compiled into `internal/common/config`.
2. **A YAML file** named `config.yaml`, looked for in `.`, `./configs` and
   `/etc/openidx`. Optional; there is no `--config` flag.
3. **Environment variables**, which win over both. Every key also has an
   automatic `OPENIDX_`-prefixed spelling: `push_mfa.enabled` is
   `OPENIDX_PUSH_MFA_ENABLED`.

A setting this codebase once accepted and no longer reads is reported at startup
in every environment, with what to set instead — see
`internal/common/config/retired.go`.

## Environment variables

### Core

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `APP_ENV` | string | `development` | `development`, `staging` or `production`. Production turns on `ValidateProduction`, which refuses to start on an insecure setting. |
| `LOG_LEVEL` | string | `info` | `debug`, `info`, `warn`, `error`. Also settable as `log_level` in the config file. |
| `PORT` | int | per service | Listening port. |
| `SERVICE_BIND_ADDR` | string | `0.0.0.0` | Address to bind. Refused for a service under a `DARK_MODE_*` tier, which must be reachable only over the overlay. |
| `SHUTDOWN_TIMEOUT_SECONDS` | int | `30` | Graceful-drain window on SIGTERM. |
| `PUBLIC_BASE_URL` | url | - | Externally reachable base URL, used to build links in email and push. |

The log format is not configurable: JSON in production, human-readable
elsewhere. There is no `SERVICE_NAME` — each binary passes its own.

### Database

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `DATABASE_URL` | string | - | PostgreSQL DSN (required). |
| `DATABASE_READ_URL` | string | - | Optional read-replica DSN for read-heavy queries. |
| `DATABASE_SSL_MODE` | string | `disable` | `disable`, `require`, `verify-ca`, `verify-full`. Production refuses anything below `require`. |
| `DATABASE_SSL_ROOT_CERT` | path | - | CA bundle for `verify-ca` / `verify-full`. |
| `DATABASE_SSL_CERT` | path | - | Client certificate for mTLS to PostgreSQL. |
| `DATABASE_SSL_KEY` | path | - | Client key for mTLS to PostgreSQL. |

Pool sizing is part of the DSN, not a separate variable — pgx reads
`pool_max_conns`, `pool_min_conns` and `pool_max_conn_lifetime` from the query
string:

```
postgres://user:password@host:5432/openidx?sslmode=verify-full&pool_max_conns=25&pool_min_conns=5
```

The services also read `DB_MAX_CONNS` (default 10) and `DB_MIN_CONNS`
(default 2) from the environment, which override the DSN's pool settings.
Before an internet-facing pilot run identity, oauth and access with
`DB_MAX_CONNS=25` and raise Postgres `max_connections` so the whole fleet
fits; see [SECURITY-HARDENING.md](../guides/SECURITY-HARDENING.md) for the
arithmetic. On the reference box `scripts/box-deploy.sh preflight` prints
the budget.

### Redis

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `REDIS_URL` | string | - | Redis URL (required). Carries the password and database number: `redis://:password@host:6379/0`. |
| `REDIS_TLS_ENABLED` | bool | `false` | Connect with TLS. Production warns when this is off. |
| `REDIS_TLS_CA_CERT` | path | - | CA bundle for the Redis TLS connection. |
| `REDIS_TLS_CERT` | path | - | Client certificate for mTLS to Redis. |
| `REDIS_TLS_KEY` | path | - | Client key for mTLS to Redis. |
| `REDIS_TLS_SKIP_VERIFY` | bool | `false` | Never in production. |
| `REDIS_SENTINEL_ENABLED` | bool | `false` | Resolve the master through Sentinel. |
| `REDIS_SENTINEL_ADDRESSES` | strings | - | Comma-separated Sentinel addresses. |
| `REDIS_SENTINEL_MASTER_NAME` | string | `mymaster` | Sentinel master name. |
| `REDIS_SENTINEL_PASSWORD` | string | - | Sentinel password, if the Sentinels require one. |

### Elasticsearch (audit search)

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ELASTICSEARCH_URL` | string | - | Elasticsearch URL. Audit search is disabled when empty; the audit trail itself is in PostgreSQL and does not depend on it. |
| `ELASTICSEARCH_USERNAME` | string | - | Basic-auth user. |
| `ELASTICSEARCH_PASSWORD` | string | - | Basic-auth password. |
| `ELASTICSEARCH_TLS` | bool | `false` | Connect with TLS. |
| `ELASTICSEARCH_CA_CERT` | path | - | CA bundle for the Elasticsearch connection. |

### OAuth / OIDC

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `OAUTH_ISSUER` | url | - | Token issuer, and the base of the discovery document. It must be the install's own public URL: browsers, phones and emailed links are sent to it (the access proxy sends browsers there to sign in; magic links and push-MFA enrollment point there). The Helm chart has no default and requires `config.oauthIssuer`. |
| `OAUTH_JWKS_URL` | url | `<OAUTH_ISSUER>/.well-known/jwks.json` | Where other services fetch the signing keys. |
| `OAUTH_LOGIN_URL` | url | `<OAUTH_ISSUER>/login` | Where `/oauth/authorize` sends a browser to sign in. Set it when the console is served from a different origin than the issuer; the reference compose stack is exactly that case. Must be absolute. |
| `DCR_ALLOW_OPEN_REGISTRATION` | bool | `false` | Allow unauthenticated dynamic client registration. |
| `DCR_INITIAL_ACCESS_TOKEN` | string | - | Bearer required for dynamic client registration when open registration is off. |
| `DCR_ORG_ID` | string | `DEFAULT_ORG_ID` | The one organization dynamic client registration creates clients in. A registration request that resolves to any other organization (by `X-Org-Slug` or a tenant's host) is refused with `401`. |
| `SSF_RECEIVER_ISSUER` | string | - | Expected issuer for inbound SSF/CAEP events. |
| `SSF_RECEIVER_JWKS_URL` | url | - | JWKS for verifying inbound SSF/CAEP events. |
| `SSF_RECEIVER_AUDIENCE` | string | the OAuth issuer | The `aud` that transmitter uses for this installation. An event for another audience is refused. |
| `EAM_ENABLED` | bool | `false` | Serve OpenIDX as a Microsoft Entra ID external authentication method under `<OAUTH_ISSUER>/eam` (discovery, `/eam/jwks`, `/eam/authorize`). Off: every `/eam` endpoint answers 404. |
| `EAM_CLIENT_ID` | string | - | The application id Entra sends as `client_id` and expects as the id_token audience. |
| `EAM_TENANT_IDS` | string | - | Comma-separated Entra tenant ids whose `id_token_hint` is accepted. Any other tenant is `access_denied`. |
| `EAM_REQUIRE_STRONG_FACTORS` | bool | `true` | Only an authenticator app, a passkey or push completes an Entra second factor (what `acr=possessionorinherence` promises). `false` also allows SMS and email codes and is reported at startup as an open gate. |

**Token lifetimes are per client, not per deployment.** Access, refresh and ID
token lifetimes are properties of the OAuth client, set on the application in
the admin console (Applications → the app → Token settings). There is no
`OAUTH_ACCESS_TOKEN_TTL`.

**The signing key is not an environment variable either.** OpenIDX signs every
token RS256 with a rotatable key stored in `oauth_signing_keys`, encrypted at
rest with `ENCRYPTION_KEY`, and published through JWKS. The shared middleware
refuses any other algorithm by name, so there is no HMAC secret to set. Rotate
with `POST /api/v1/admin/oauth/signing-keys/rotate`.

### Encryption and secrets

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ENCRYPTION_KEY` | string | - | 32-byte key protecting encrypted-at-rest fields: the OAuth signing key, identity-provider client secrets, SMTP credentials, and the directories' credentials (LDAP bind passwords, Azure AD client secrets, HR API keys). Required in production. Every service needs the same one: admin-api seals the directory credentials, and identity-service and oauth-service open them to sign users in. Losing it costs every outstanding token. |
| `ENCRYPTION_KEYS` | string | - | Comma-separated `id:key` pairs for staged rotation, each key in base64. In production a service does not start when this is set and cannot be used. |
| `ENCRYPTION_ACTIVE_KEK_ID` | string | - | Which key in `ENCRYPTION_KEYS` new writes use. |
| `ACCESS_SESSION_SECRET` | string | - | Signs the access proxy's session cookies. Required in production. |
| `AUDIT_CHAIN_SECRET` | string | - | HMAC key the audit hash chain seals events with. Deliberately separate from every other secret: whoever can write the audit database must not hold the key that would let them re-seal a doctored trail. Required in production. |
| `AUDIT_CHAIN_INTERVAL` | duration | `1m` | How often the sealer sweeps for unsealed rows. |
| `RECORDINGS_ENCRYPTION_KEY` | string | - | 32 random bytes in base64. Seals the recordings of privileged sessions after they end, and remote-support recordings in local storage. Without it they stay unencrypted. Losing it loses the recordings. |
| `RECORDINGS_ENCRYPTION_KEYS` | string | - | Comma-separated `id:key` pairs for rotation. When set, it replaces the key above, which counts as id 0. |
| `RECORDINGS_ENCRYPTION_ACTIVE_KEY_ID` | integer | `0` | Which of those keys new recordings use. |
| `RECORDINGS_DEFAULT_RETENTION_DAYS` | integer | `0` | How long recordings are kept where the organization set no period. Unset: 90 days when remote support has a recording store, otherwise no limit. |
| `VENDOR_WEB_JOURNAL_RETENTION_DAYS` | integer | `90` | How long the journal of a vendor user's requests through the identity-aware proxy is kept. `0` keeps it. Each session keeps at most its newest 1000 requests. |
| `VAULT_KEK` | string | - | Key-encryption key for the PAM credential vault. Governance, admin-api and access-service refuse to start without a vault keyring, by design. |
| `VAULT_KEKS` | string | - | Comma-separated `id:key` pairs for vault KEK rotation. |
| `VAULT_ACTIVE_KEK_ID` | string | - | Which vault KEK new writes use. |
| `VAULT_REVEAL_LEASE_TTL_SECONDS` | int | `300` | How long a revealed credential stays checked out. |
| `BAO_ADDR` | url | - | OpenBao / Vault address, when the KEK is held externally. |
| `BAO_TOKEN` | string | - | Token for that server. |
| `BAO_KEK_PATH` | string | - | Path to the KEK secret. |
| `BAO_CACERT` | path | - | CA bundle for that server. |
| `INTERNAL_SERVICE_TOKEN` | string | - | What the services present to one another, in `X-Internal-Token`, on calls no user makes: access-service's policy checks against governance, every audit event it posts, and the code exchange that finishes a sign-in to a published application (without the token on both services, all of those exchanges share one address's `RATE_LIMIT_AUTH_REQUESTS`). The audit service writes an event only for a caller presenting it; unset, it accepts none and warns at startup. Set the same value on audit-service, access-service, governance-service and oauth-service. `scripts/generate-secrets.sh` and `scripts/lite-up.sh` write one; the Helm chart generates one and keeps it across upgrades (`secrets.internalServiceToken` overrides it). |

### Network security

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `CORS_ALLOWED_ORIGINS` | strings | `*` | Comma-separated origins. Production refuses `*`. Methods and headers are fixed by the middleware and are not configurable. |
| `AUDIT_STREAM_ALLOWED_ORIGINS` | strings | localhost | Origins allowed to open the audit-event WebSocket. Guards against cross-site WebSocket hijacking; production requires an explicit list. |
| `CSRF_ENABLED` | bool | `true` | Enable CSRF protection on cookie-authenticated writes through the access proxy. Production requires `true`. |
| `CSRF_TRUSTED_DOMAIN` | string | - | Empty (default): a cookie-authenticated write through the access proxy is accepted only from the host it is addressed to. Set to a host name to also accept that host and every host under it. A parent domain admits every application under it, so name one host. The compose files pass it to access-service; Helm value `config.csrfTrustedDomain`. |
| `ACCESS_REQUEST_BARRIER` | string | `observe` | `observe` or `enforce` for the access proxy's [cross-application request barrier](#cross-application-request-barrier). There is no `off`; any other value stops startup. |
| `PUBLISH_PLATFORM_HOSTS` | strings | - | Services of this install that must not be the target of a published application or route, in addition to what the access service dials itself: comma-separated host names, IP addresses and URLs. Each is refused as a publish target by name and by every address it resolves to. While a name has had no answer from the resolver (neither addresses nor "no such host"), publish targets are refused as unverifiable for up to 30 seconds after it is first needed; after that the name is refused by itself only, a warning names it, and its addresses are refused once a lookup succeeds (a name that answered before keeps its last addresses). Network resources refuse these names only as spelled, and listed IP addresses; they do not resolve the names. A network does not belong here (use `NETWORK_TARGET_DENY_CIDRS`). The compose files set it to their own services, and `PUBLISH_PLATFORM_HOSTS_EXTRA` adds to theirs; the Helm chart computes it from its Service names, and `config.publishPlatformHostsExtra` adds to those. A compose file or deployment written by hand has to set it. Read by access-service. |
| `OIDX_TRUSTED_PROXIES` | strings | loopback | Proxies (comma-separated CIDRs or IP addresses) whose `X-Forwarded-For` is believed, and, at the access service, whose `X-Forwarded-Proto` decides the scheme a proxied application is told. Empty trusts loopback only (`127.0.0.1`, `::1`); a list replaces that default, and `OIDX_EDGE_TRUSTED_CIDRS` adds to it. From any other hop the client IP is the hop's own address, so everyone behind it shares the per-address limits. `*` believes `X-Forwarded-Proto` from any hop but not `X-Forwarded-For`, so the client IP stays the hop's own address; it is refused in production. Signing in to a proxied application does not depend on it. |
| `GEOIP_SERVICE_URL` | string | - | Your own location service, asked at `<url>/<ip>`. It answers with JSON: `country_code`, and optionally `country`, `city`, `lat` and `lon`. Sign-in's country block, the `allowed_countries` condition of a route or application, sign-in risk and access policies use it. Empty, no address is looked up: a list of blocked countries blocks nobody, `allowed_countries` refuses nobody (saving one says so), and sign-in risk does not see an unusual place or impossible travel. A private, loopback, link-local or carrier-grade NAT address is in no country: neither list refuses it. With the service set, an `allowed_countries` list refuses a public address whose country cannot be read; the country block lets it in. The proxy asks only where something reads the country (`allowed_countries`, or a route policy on `geo.country`), once per address at a time, waits at most 2 seconds, and after 5 failures in a row stops asking for 30 seconds. A country already read is kept and used while the service fails. Continuous verification does not end a session because a lookup failed. `http://ip-api.com/json` works for the first two, over plain HTTP and under that service's terms. |
| `PASSWORD_BREACH_CHECK` | bool | `true` | Refuse a new password that has appeared in a data breach. The identity service (and the OAuth service, for a password changed at sign-in) sends the first five characters of the password's SHA-1 to `api.pwnedpasswords.com` and compares the answer itself. When the service cannot be reached within 3 seconds, the password is accepted and a warning is logged. Set `false` on a network with no way out. |
| `OIDX_OUTBOUND_ALLOWLIST` | strings | - | Internal destinations that URLs an organization's administrator types in may reach anyway: comma-separated CIDRs, IP addresses and host names (`*.corp.example` matches its subdomains). Those URLs -- webhook subscriptions, audit-stream webhooks, outbound SCIM targets, SSF stream delivery endpoints, SAML metadata URLs, upstream OIDC identity providers' discovery documents, the token and userinfo endpoints of social sign-in providers, SSF transmitters' key sets and a BambooHR base URL -- are requested from inside your network, so they reach public addresses only: one that names or resolves to a loopback, private (RFC 1918, `fc00::/7`), link-local (the cloud metadata address `169.254.169.254` included), shared (`100.64.0.0/10`), unspecified, multicast or reserved address, in any spelling, is refused when it is saved (400) and again at every connection, and redirects are not followed. Empty, the default, allows nothing internal. It applies to every organization on the install, so name the receiver, never the network the services run on. Addresses that are normally on your own network -- applications' back-channel and SAML logout endpoints, an SMS webhook, EDR consoles and MCP servers -- may be private without being listed; loopback, link-local and the platform's own stores are refused there, and the list admits the first two. An entry that does not parse is logged at startup, and the list then allows nothing. Read by admin-api, identity-service, access-service, audit-service, provisioning-service and oauth-service; Helm value `config.outboundAllowlist`. |
| `OIDCRP_ALLOW_LOOPBACK` | bool | `false` | Lets an upstream identity provider's issuer (and its discovery, token and JWKS URLs) be a plain-http loopback address. For tests and single-host development only. Without it, federated-sign-in discovery goes through the same outbound guard as `OIDX_OUTBOUND_ALLOWLIST`: internal addresses are refused at every connection, and redirects are followed only to https. Read by identity-service and oauth-service. |
| `TLS_ENABLED` | bool | `false` | Serve HTTPS directly rather than behind a terminating proxy. |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` / `TLS_CA_FILE` | path | - | Certificate, key and CA for that listener. |

### Rate limiting

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ENABLE_RATE_LIMIT` | bool | `true` | Mount the distributed rate limiter. |
| `RATE_LIMIT_REQUESTS` | int | `100` | Requests allowed per window on ordinary routes. |
| `RATE_LIMIT_WINDOW` | int | `60` | Window in seconds. |
| `RATE_LIMIT_AUTH_REQUESTS` | int | `20` | Requests allowed per window on authentication routes, which fail **closed** when Redis is unreachable. |
| `RATE_LIMIT_AUTH_WINDOW` | int | `60` | Window in seconds for authentication routes. |
| `RATE_LIMIT_PER_USER` | bool | `false` | Key the limiter on the authenticated user rather than the client IP. Also counts `/oauth/login` and `/eam/*` against the submitted username (hashed, lower-cased) at the auth-tier limit, so rotating IPs cannot spray one account. Recommended `true` for internet-facing deployments; see [SECURITY-HARDENING.md](../guides/SECURITY-HARDENING.md). |
| `RATE_LIMIT_LOCAL_FALLBACK_MAX` | int | `60` | Seconds the authentication tier may be enforced from a process-local counter while Redis is unreachable, before it fails closed again. `0` fails closed on the first failed call. |
| `RATE_LIMIT_REPLICA_HINT` | int | `3` | Replica count the local fallback divides the authentication quota by, since replicas cannot see each other's counters. Too low admits more than intended; too high refuses legitimate logins early. |

### Load shedding

Two bounds that are not rate limits. The limiter above counts arrivals; these
bound what the process is **carrying**, and what one tenant's work **costs**.
Both are off by default, and mounting them changes nothing until they are sized.

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ADMISSION_MAX_INFLIGHT` | int | `0` (off) | How many requests this process may carry at once. Above it, requests queue briefly and are then refused with `503` and a `Retry-After`. Size it against the connection pool behind the service — a guessed number is a self-inflicted outage. |
| `ADMISSION_QUEUE_TIMEOUT` | duration | `250ms` | How long a request waits for a slot before it is refused. Keep it well under the caller's own timeout. An unparseable value is refused at startup. |
| `ADMISSION_RETRY_AFTER` | duration | `1s` | The `Retry-After` sent with that `503`. |
| `RATELIMIT_COST_MODE` | enum | `off` | `off`, `observe` or `enforce`. Ranks routes by what they cost the platform and, over budget, sheds the expensive classes while cheap ones keep flowing. `observe` reports what it *would* refuse (`openidx_ratelimit_cost_rejected_total`) without refusing anything — run it before `enforce`. A value that is not one of the three is refused at startup. |
| `RATELIMIT_COST_BUDGET` | int | `0` (off) | Cost units one tenant may spend per window. Cost classes are 1 (discovery, JWKS — never shed and never charged), 2 (introspection, userinfo), 5 (token issuance, every login and second-factor step) and 10 (analytics, reports, exports, bulk). Zero disables the budget however the mode is set. |
| `RATELIMIT_COST_WINDOW` | int | `60` | The budget's accounting window, in seconds. |

### Enforcement gates

Each of these decides whether a control that is *displayed* is also *enforced*.
`ValidateProduction` reports the ones still in report mode at startup, and the
ops cockpit shows them, so a production install cannot pass the production
gate without seeing which gates are open.

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ACCESS_ASSIGNMENT_ENFORCE` | bool | `false`; fresh installs `true` | Deny an unassigned user at `/oauth/authorize`, at the access proxy and at the Ziti dial, rather than logging the decision. A published application is not covered by this setting: assignment always binds on it. `scripts/generate-secrets.sh` and the Helm chart set it to `true` on a fresh install; an existing install keeps its value (see [Turning the gates on for an existing install](#turning-the-gates-on-for-an-existing-install)). |
| `ABAC_ENFORCE` | string | `off`; fresh installs `observe` | `off`, `observe` or `enforce` for attribute-based policies at `/oauth/authorize` and the access proxy. Fresh installs start in `observe`, which audits every would-be denial and refuses no one, and they stay there: no install is switched to `enforce` for you (decided in [#956](https://github.com/mhmtgngr/openidx/issues/956)). You turn it on after reviewing the `access.abac.would_deny` records (step 2 of [Turning the gates on for an existing install](#turning-the-gates-on-for-an-existing-install)). |
| `ENABLE_OPA_AUTHZ` | bool | `false`; fresh installs `true` | Put OPA in the request path of admin-api, governance-service and provisioning-service. Read the [OPA section](#opa) first. |
| `OPA_AUTHZ_MODE` | string | `enforce`; fresh installs `observe` | With OPA in the path: `enforce` refuses what the policy does not grant, `observe` logs it. |
| `PAM_SESSION_RISK_GATE` | string | `off` | `off`, `observe` or `enforce` for the PAM session risk score. |
| `PAM_SESSION_RISK_THRESHOLD` | int | `70` | Score at or above which the gate bites. |
| `PAM_SSH_REQUIRE_HOST_KEY` | bool | `false` | Refuse an SSH session to a host whose key is not pinned. |
| `PAM_REQUIRE_ZTNA` | string | `off` | `off`, `observe` or `enforce` for whether a privileged session may reach its target off the overlay. In `enforce`, a launch is refused unless the entry's `reach_mode` is `ziti`, and a website entry — which returns a raw URL and brokers nothing — is refused outright. `observe` refuses nothing and audits every launch that `enforce` would refuse, so the affected entries can be counted first. **`enforce` also refuses to start** unless `GUACAMOLE_ZITI_PUBLIC_URL` is set and differs from `GUACAMOLE_PUBLIC_URL`: the broker&rarr;target leg is this service's decision, but the user&rarr;broker leg is closed by the overlay broker being published at an overlay address and nowhere else, and that is the configuration it needs. The mode is reported to the launcher as `require_ztna` on `GET /pam/broker/status`, so the console disables Connect on an entry `enforce` would refuse instead of firing a request that returns `403`; what is reported is what the service will do, so an unrecognised value reads `off` there too. The gate holds at every launch path: an entry's Connect, a Windows app launch and the browser SSH terminal. Under `enforce` an entry on the overlay also cannot be moved back to direct reach: `POST /pam/entries/:id/ziti/disable` answers `409` with `ztna_required_direct_reach` (delete the entry to retire it), and under `observe` the move is audited as one `enforce` would refuse. A new entry still starts with `reach_mode` `direct` and launches only once its overlay service is enabled. An external (vendor) user's launch is held to `enforce` whatever this says, and `require_ztna` reads `enforce` for them. |
| `POSTURE_DEVICE_TRUST_GATE` | string | `off` | `off`, `observe` or `enforce` for the device-trust posture check. |
| `STEPUP_GATE` | string | `off` | `off`, `observe` or `enforce` for MFA freshness. In `enforce`, a PAM launch (the browser SSH terminal included) or credential reveal, and any write made with admin authority, is refused with `step_up_required` when the session's last verified second factor is older than the window. Reads are never gated; API keys, service accounts and client-credentials tokens are never gated. Read by admin-api, access-service, oauth-service (OAuth client, SAML service-provider and SSF stream management), identity-service (users, groups, roles, identity providers; not the self-service routes, where a second factor is enrolled), governance-service (policies, campaigns, reviews and access-request decisions) and provisioning-service (rules, outbound targets, and SCIM writes made with a person's token); set it on all six. |
| `STEPUP_MAX_AGE` | duration | `15m` | The freshness window `STEPUP_GATE` applies. The console's Security &rarr; re-authentication interval (`security.reauth_interval`, in seconds) overrides it when set above zero. |
| `SHOW_ALL_APPS_WHEN_UNASSIGNED` | bool | `false` | Show every application to a user with no assignments. A convenience for a fresh install; it is not an authorization decision. |
| `DEV_ADMIN_BYPASS` | bool | `false` | Development-only administrator bypass. Production refuses to start with it on. |
| `ACCESS_API_REQUIRE_AUTH` | bool | `false` | Require authentication on the access API. `false` yields soft auth in development. |
| `ADMIN_API_REQUIRE_AUTH` | bool | `false` | Require authentication on the admin API. `false` yields soft auth in development. |
| `DEBUG_OTP_IN_RESPONSE` | bool | `false` | Return OTP codes in API responses. Development only, and production refuses to start with it on. |

Every `off`/`observe`/`enforce` setting in this section, and
`RATELIMIT_COST_MODE`, refuses to start on a value it does not recognise, and
the error names the setting. Before this, most gates quietly read a typo such
as `ABAC_ENFORCE=true` as `off`. An install that carries such a value stops at
startup after the upgrade until the value is corrected.

#### Cross-application request barrier

Published applications are sibling hosts, so a page of one can make a browser
send another's session cookie with a fetch, a form post, a frame or a
WebSocket. The access proxy judges every request that carries its session
cookie, before it reads the session:

- `Sec-Fetch-Site: same-origin` or `none` passes.
- `same-site` or `cross-site` passes only for a top-level `GET` navigation, or
  when `Origin` is exactly one of the route's `cors_allowed_origins`.
- Without `Sec-Fetch-Site`, a write or a WebSocket upgrade passes only when
  `Origin` (or `Referer`) is the application's own origin or a listed one.

`ACCESS_REQUEST_BARRIER=observe`, the default, refuses only the writes the
origin check refused before it (`CSRF_ENABLED`, `CSRF_TRUSTED_DOMAIN`) and
records the rest of what `enforce` would refuse. `enforce` answers those `403`;
`CSRF_ENABLED` and `CSRF_TRUSTED_DOMAIN` then admit nothing on an application
host. See the [rollout runbook](https://github.com/mhmtgngr/openidx/blob/main/docs/runbooks/enforce-rollout.md#the-request-barrier-access_request_barrier) for reading
the records and switching. It does not stop a top-level `GET`, and it is not
applied to forward-auth routes, where the edge carries the request.

#### Turning the gates on for an existing install

A fresh install gets assignment enforcement and ABAC in `observe` from its
generated `.env` or from the Helm chart. ABAC stays in `observe` until you
move it: it is not switched to `enforce` by default (decided in
[#956](https://github.com/mhmtgngr/openidx/issues/956)), so a fresh install
still takes the last part of step 2. An existing install keeps what it has:
the compose file falls back to `false` and `off` when `.env` does not set them,
and a Helm upgrade keeps the value the running release already has. Turn the
gates on in this order, one at a time:

1. **Application assignment.** Read `GET /api/v1/access/assignment-report`
   until nobody you care about appears in it. It is a reliable go/no-go only
   when it reports `reachability_source=controller`, `incomplete_users=0` and
   `users_evaluated` above zero. Assign the missing users or groups. Then set
   `ACCESS_ASSIGNMENT_ENFORCE=true` for oauth-service and access-service, or
   `config.accessAssignmentEnforce: true` in Helm, and restart both services.
   An application published with App Publish does not wait for this: it is
   reachable only by the people assigned to it, the administrator who published it
   included only if assigned, whatever the setting says.
2. **ABAC.** Set `ABAC_ENFORCE=observe` for oauth-service, access-service and
   governance-service, or `config.abacEnforce: observe` in Helm. Read the
   `access.abac.would_deny` records on the Unified Audit page, or from
   `GET /api/v1/access/audit/unified?event_type=access.abac.would_deny`. Each
   names the user, the application and the policy that would have refused
   them. When they name only the people a policy is meant to stop, set
   `enforce` the same way and restart those services. From then on a refusal
   is recorded as `access.abac.denied`.
3. **OPA.** Put it in `observe`, read the log, then set `enforce`: see
   [OPA](#opa).

With Helm, a render made by `helm template` cannot see the running release, and
that includes the GitOps tools that render this way. In that case, set
`config.accessAssignmentEnforce`, `config.abacEnforce` and `config.opaAuthz`
explicitly, so that a redeploy does not decide them for you.

### OPA

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `OPA_URL` | string | - | OPA server URL. The decision path is fixed at `/v1/data/openidx/authz`. |
| `OPA_DECISION_CACHE_TTL_SECONDS` | int | `5` | How long a decision is cached. `0` disables caching. |

There is no `OPA_DEV_MODE`. When OPA enforces and is unreachable the middleware
fails closed in production and open elsewhere, which is a property of `APP_ENV` rather than a
switch of its own.

The policy the services query is `deployments/docker/opa/policies/authz.rego`.
The compose stack mounts it into the `opa` container. The Helm chart ships a
copy that the OPA pods load, unless `opa.policyConfigMap` names a ConfigMap of
your own. CI checks that the policy parses and runs its tests
(`deployments/docker/opa/tests`), and the kind job asks the running OPA for a
decision.

Unless OPA enforces, governance-service itself keeps the writes that run the
governance program to an administrator (`admin` or `super_admin`): approval,
ABAC and governance policies, campaigns, creating, editing and moving access
reviews, and the SoD, privileged-account and entitlement jobs. Anyone else
gets `403` with `admin_required`. Filing, cancelling and deciding access
requests, deciding the items of a review one is the reviewer of, and the
evaluate routes stay open to signed-in users; their handlers decide who may do
each. Reading the program's own data, the policies, campaigns, SoD violations,
privileged accounts and entitlements, needs an administrator, an operator or
an auditor (`reader_required` for anyone else); a user's requests and
approvals, and the reviews they are the reviewer of, stay theirs to read. With
OPA enforcing, the policy's role table decides these writes and reads instead.

A fresh install puts OPA in the request path in `observe`: it logs what the
policy would refuse, and the services' own checks decide, as without OPA. The
generated `.env` and the Helm chart set that. An existing install keeps what it
has: the compose files fall back to `false` when `.env` does not name
`ENABLE_OPA_AUTHZ`, and a Helm upgrade keeps the running release's values. The
lite install runs no OPA. No install is switched to `enforce` for you. On a
fresh install, start at step 2:

1. Set `ENABLE_OPA_AUTHZ=true` and `OPA_AUTHZ_MODE=observe` (Helm:
   `config.opaAuthz: observe`). Nothing is refused, and the services' own checks
   stay in place.
2. Look for `OPA would deny request (observe)` in the logs of the three
   services. Each names the route and the user. Give those people a role the
   policy's table knows, or change the policy.
3. Set `OPA_AUTHZ_MODE=enforce`. From then on OPA refuses any request the
   policy does not grant, and any request at all while OPA cannot be reached.

The policy grants every signed-in user the routes the services themselves open
to them (`signed_in_routes`): their access requests, approvals, reviews and
notifications, the application catalogue and their organizations. The service
then checks each caller against the request itself. An identity provider's
machine credential reaches the SCIM server. An API key that a service accepts
reaches the signed-in routes, within its scopes.

The services also tell OPA what was delegated to the caller in the organization
the request acts in (`input.user.delegated_permissions`, as `resource:action`),
so a policy of your own can use it. A delegation made with a scope narrower
than the organization is sent without that scope. The shipped policy grants a delegate the
routes that a service guards with that same permission (`delegated_routes`), and
the service's other checks on the route still apply. governance-service and
provisioning-service guard no route that way.

In production a service with OPA enforcing does not start until OPA answers with
a decision; one that is running without the policy does not count.

The signed-in routes include the reviewer's routes of an access review, since a
review's reviewer need not be an auditor. Any signed-in user can list reviews,
read a review and its items, and decide items. governance-service
shows a caller who is neither an administrator nor an auditor only the reviews
they are the reviewer of, and lets only the reviewer or an administrator decide
one. Creating, editing and moving a review stay with the role table. This
read scope holds with OPA off too.

### Multi-factor authentication

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `WEBAUTHN_RP_ID` | string | `localhost` | WebAuthn relying-party ID. Must be the registrable domain, or browsers refuse registration. |
| `WEBAUTHN_RP_ORIGINS` | strings | localhost | Origins allowed to complete a WebAuthn ceremony. |
| `WEBAUTHN_IOS_APP_ID` | string | - | Apple app id, for `/.well-known/apple-app-site-association`. |
| `WEBAUTHN_ANDROID_PACKAGE` | string | - | Android package name, for `/.well-known/assetlinks.json`. |
| `WEBAUTHN_ANDROID_SHA256` | string | - | Android signing-certificate fingerprint for the same file. |
| `PUSH_MFA_ENABLED` | bool | `true` | Push MFA. Off refuses enrolment and refuses to raise a challenge. |
| `PUSH_MFA_CHALLENGE_TIMEOUT` | int | `60` | Seconds a push challenge stays answerable. |
| `PUSH_MFA_FCM_CREDENTIALS_FILE` | path | - | Firebase service-account JSON for FCM HTTP v1 (Android and web push). |
| `PUSH_MFA_FCM_PROJECT_ID` | string | - | Firebase project. Defaults to the `project_id` in the credentials file. |
| `PUSH_MFA_APNS_KEY_ID` / `PUSH_MFA_APNS_TEAM_ID` / `PUSH_MFA_APNS_KEY_PATH` / `PUSH_MFA_APNS_BUNDLE_ID` | string | - | APNs token authentication for iOS push. |
| `PUSH_MFA_APNS_PRODUCTION` | bool | `false` | Use the production APNs host rather than the sandbox. |
| `PUSH_DEVICE_STALE_DAYS` | int | `30` | Days a push device may go unseen before the login stops offering it as the only way in and shows the user's fallbacks (backup code, email code, an administrator's bypass code) beside it. |
| `PUSH_DEVICE_DISABLE_DAYS` | int | `90` | Days a push device may go unseen before identity-service's sweep disables it (it is never deleted; re-registering re-enables it). `0` turns the sweep off. |
| `NTFY_BASE_URL` | url | - | Self-hosted ntfy server for push, the transport the OpenIDX mobile client uses. |
| `NTFY_TOKEN` | string | - | Bearer for that server. |
| `NTFY_TOPIC_SECRET` | string | - | Secret from which per-device topics are derived. |
| `MFA_INLINE_ENROLLMENT` | bool | `true` | When an MFA policy refuses a sign-in because the person has none of the methods it requires (the grace period is over, or an external user has no authenticator app, passkey or push device), let them add an authenticator app or a passkey on the login page and finish the sign-in, instead of refusing it with `mfa_enrollment_required`. Email codes are never offered to external users. Read by oauth-service. |
| `SAML_IDP_ENABLED` | bool | `false` | Turn on SAML sign-on to registered service providers, starting at the service provider (`/saml/idp/sso`) or at OpenIDX (`/saml/idp/sso/unsolicited`). Both apply the sign-in and application rules an OpenID Connect sign-in does. Helm: `config.samlIdpEnabled`. Read by oauth-service. |
| `SAML_ALLOW_SHA1` | bool | `false` | Accept a SAML request or response that is signed with RSA-SHA1 or uses a SHA-1 digest. Such a message is refused by default. For a partner that cannot sign with RSA-SHA256 yet. |
| `ADAPTIVE_MFA_ENABLED` | bool | `true` | Step up based on the login risk score. |
| `SMS_ENABLED` | bool | `false` | Offer the SMS OTP factor. |
| `SMS_PROVIDER` | string | `mock` | `twilio`, `aws_sns`, `netgsm`, `ileti_merkezi`, `verimor`, `turkcell`, `vodafone`, `turk_telekom`, `mutlucell`, `webhook`, or `mock`. **`mock` counts as not configured**: the factor refuses rather than reporting a code it never sent, and production refuses to start with `SMS_ENABLED=true` and `SMS_PROVIDER=mock`. |
| `TWILIO_ACCOUNT_SID` / `TWILIO_AUTH_TOKEN` / `TWILIO_FROM_NUMBER` | string | - | Twilio credentials. |
| `SMS_WEBHOOK_URL` / `SMS_WEBHOOK_API_KEY` | string | - | Generic webhook provider. |
| `AWS_REGION` / `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | string | - | SNS credentials; omitted, the SDK's own chain applies. |

The Turkish gateways take `NETGSM_*`, `ILETIMERKEZI_*`, `VERIMOR_*`,
`TURKCELL_SMS_*`, `VODAFONE_SMS_*`, `TURKTELEKOM_SMS_*` and `MUTLUCELL_*`
credentials; see `internal/common/config/config.go` for the exact names.

TOTP parameters are fixed at the RFC 6238 defaults an authenticator app expects
— 6 digits, a 30-second period, SHA-1 — and are not configurable.

### Email

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `SMTP_HOST` | string | - | SMTP server. Email is disabled when empty. |
| `SMTP_PORT` | int | `587` | SMTP port. |
| `SMTP_USERNAME` / `SMTP_PASSWORD` | string | - | SMTP credentials; the password is encrypted at rest when stored through the console. |
| `SMTP_FROM` | string | - | From address of system mail. Use one at a domain you own: replies and bounces go there, and its SPF and DMARC records decide delivery. |

TLS verification is not optional and there is no from-name override; the display
name comes from the email template.

### Observability

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `TRACING_ENABLED` | bool | `false` | Emit OpenTelemetry traces. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | string | - | OTLP collector. Standard OpenTelemetry variable, read by the SDK. |
| `OTEL_SERVICE_NAME` | string | per service | Service name on the spans. |
| `OTEL_TRACES_SAMPLER` / `OTEL_TRACES_SAMPLER_ARG` | string | - | Sampler and its argument, e.g. `traceidratio` and `0.1`. |
| `OTEL_RESOURCE_ATTRIBUTES` | string | - | Extra resource attributes. |

Prometheus metrics are always served at `/metrics` and health at `/health`;
neither has a switch, so there is nothing to turn off by accident.

### Audit forwarding

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `AUDIT_SIEM_ENABLED` | bool | `false` | Forward audit events to a SIEM. |
| `AUDIT_SIEM_ENDPOINT` | string | - | `host:port` for `syslog` and `cef`; the collector URL for `hec`. |
| `AUDIT_SIEM_FORMAT` | string | `syslog` | Wire format: `syslog`, `cef` or `hec` (Splunk HEC). |
| `AUDIT_SIEM_TOKEN` | string | - | Splunk HEC token (`hec` only). |
| `AUDIT_SIEM_TLS` | bool | `false` | TLS for `syslog` and `cef`; `hec` follows the URL's scheme. |
| `AUDIT_SIEM_INSECURE_SKIP_VERIFY` | bool | `false` | Never in production. |
| `AUDIT_SIEM_BATCH_SIZE` | int | `200` | Events per batch. |
| `AUDIT_SIEM_POLL_SECONDS` | int | `5` | How often the forwarder sweeps. |
| `AUDIT_SIEM_HOSTNAME` | string | the OS hostname | Hostname stamped on forwarded events. |
| `AUDIT_EDGE_ADDR` | string | - | A second audit-service listener (for example `:8014`) serving every route except event ingestion, which answers 404 there. For an edge that cannot refuse `POST /api/v1/audit/events` while passing the `GET`: the Helm chart routes the audit prefix of its Ingress here. Empty: one listener. |

Retention and archival are configured in the admin console under Audit →
Archival, not here: they are per organization.

### Backups

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `BACKUP_DIR` | path | - | Where `cmd/backup` writes dumps. |
| `BACKUP_WATCH_DIR` | path | - | admin-api only: a directory of `openidx_backup_*.sql.gz` dumps whose newest one it reports on `/metrics` for `OpenIDXBackupStale`. The Compose production stack sets it. |
| `BACKUP_RETENTION_COUNT` | int | `7` | How many dumps to keep. |
| `BACKUP_ENCRYPTION_KEY` | string | - | Encrypts the dump at rest. |
| `BACKUP_S3_BUCKET` / `BACKUP_S3_ENDPOINT` / `BACKUP_S3_REGION` / `BACKUP_S3_ACCESS_KEY` / `BACKUP_S3_SECRET_KEY` | string | - | Object storage for off-host copies. |

### Networking overlay (OpenZiti, BrowZer, APISIX)

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ZITI_ENABLED` | bool | `false` | Manage an OpenZiti overlay. The access service also dials PAM SSH entries on the overlay itself (browser terminal, command gate), with its own identity; while that connection is down those launches are refused. |
| `ZITI_CTRL_URL` / `ZITI_CTRL_URLS` | url | - | Controller address, or a comma-separated set for HA. |
| `ZITI_ROUTER_IMAGE_TAG` | string | `1.6.12` | `openziti/ziti-router` image tag the console's "Add router" command pins (`POST /api/v1/access/ziti/fabric/routers/enroll-token`). Keep it at the controller's version (`ZITI_VERSION` in the compose files): a router newer than its controller is unsupported. A request may override it with `image_tag`. |
| `ZITI_ADMIN_USER` / `ZITI_ADMIN_PASSWORD` | string | - | Controller credentials. |
| `ZITI_IDENTITY_DIR` | path | `/ziti` | Where enrolled identities are written. |
| `ZITI_INSECURE_SKIP_VERIFY` | bool | `false` | Never in production. |
| `ZITI_PER_ORG_ATTRIBUTES` | bool | `false` | Scope overlay attributes per organization. |
| `ZITI_ORPHAN_SWEEP` | string | `observe` | `off`, `observe` or `enforce` for the network-resource orphan sweep (runs with the reconciler, one replica every 15 minutes). It lists the controller's configs, services, service policies and service-edge-router policies and picks out only the ones the network reconciler writes for an application (`openidx-net-<application uuid>` and its `-intercept`/`-host` configs of the matching type, its `openidx-dial-`/`openidx-bind-`/`openidx-serp-` policies, the service only with the `openidx-managed` attribute). One whose application no longer owns a network service (row deleted, disabled, not kind `network`, or no network target) is an orphan. `observe` logs each one (`ziti orphan sweep: would delete ...`) and counts it in `openidx_ziti_network_orphans_total`; `enforce` deletes them, policies first, and writes a `ziti_network_orphan_deleted` audit event per object. Nothing without that name shape is ever touched, and a failed or incomplete controller listing or database read deletes nothing. An unrecognised value reads as `observe`. |
| `ZITI_ORPHAN_SWEEP_GRACE_MINUTES` | int | `30` | An application with any object younger than this is left for a later run, so a reconcile pass creating it on another replica is never raced. Minimum `5`. |
| `ZITI_ORPHAN_SWEEP_MAX_DELETES` | int | `20` | Most objects one `enforce` run deletes; the rest wait for the next run and are counted as `over_cap`. Maximum `500`. |
| `APISIX_ADMIN_URL` | string | `http://localhost:9180` | APISIX admin API. |
| `APISIX_ADMIN_KEY` | string | - | APISIX admin key. |
| `APISIX_EDGE_ENABLED` | bool | `false` | Reconcile edge routes into APISIX. |
| `APISIX_FORWARD_AUTH_URI` | url | - | The access service's forward-auth endpoint as APISIX reaches it, e.g. `http://access-service:8007/api/v1/access/auth/decide`. A pool-backed edge route that requires sign-in or has an inline policy carries a `forward-auth` plugin asking it; with this empty such a route is not rendered. With the APISIX edge on, its address is also where each application host without an upstream pool or BrowZer is routed, and its host counts as one of OpenIDX's own, never an application host. |
| `APISIX_CONFIG_PATH` | path | - | APISIX config file the bootstrapper writes. |
| `BROWZER_ENABLED` | bool | `false` | Manage a BrowZer bootstrapper for clientless access: create the BrowZer objects on the controller at start and accept requests that turn BrowZer on. Off on a new install; the reference compose files and env templates pass it on with the same `false` fallback. BrowZer is frozen (ADR 0005): with it off, every request that turns BrowZer on (quick create, the feature endpoint, the install-wide and per-service `/ziti/browzer` enable endpoints, app publish with `enable_browzer`) is refused with `400`. The flag does not change a route that already is a BrowZer route, and it does not stop the BrowZer containers of `docker-compose.yml`. An install that sets it keeps its value. An install with BrowZer routes that did not set it must set `BROWZER_ENABLED=true` before it upgrades. The bootstrapper image is pinned by digest. |
| `BROWZER_CLIENT_ID` | string | `browzer-client` | OAuth client BrowZer uses. |
| `ZITI_USER_SYNC_BATCH` | int | `100` | Users without an overlay identity the access service creates per sync tick, and stale identities it refreshes. Clamped to 1000. |
| `ZITI_USER_SYNC_INTERVAL` | duration | `30s` | Sync tick. Minimum `5s`. A BrowZer sign-in also queues an on-demand sync of that user in Redis, drained every few seconds, so a first clientless visit does not wait for the tick. |
| `ACCESS_PROXY_DOMAIN` | string | `localhost` | Externally reachable host of the access proxy. It is the host of every temporary vendor-access link, so it must be a name the **outside party** can resolve. Production refuses a loopback value (`localhost`, `127.0.0.0/8`, `::1`, `*.localtest.me`, `*.nip.io`): a link built from one opens the recipient's own machine. Left empty, link issuance refuses with a message naming this setting. |

`ZITI_*`, `BROWZER_*` and `GUACAMOLE_*` have more variables than are useful to
list here; `internal/common/config/config.go` carries the complete set with a
comment apiece.

### Multi-tenancy

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `DEFAULT_ORG_ID` | uuid | - | Organization a request with no tenant signal belongs to. It does not decide who administers the install. |
| `DEFAULT_ORG_FALLBACK` | bool | `false` | Use it, rather than refusing a request with no tenant signal. |
| `TENANT_BASE_DOMAIN` | string | - | Base domain from which a subdomain identifies the tenant. |

### Access Requests

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `ACCESS_REQUEST_MAX_DURATION_HOURS` | int | `2160` (90 days) | Longest window a time-bound access request may elevate somebody for |

A request over the ceiling is **refused**, with the maximum named in the error,
and never silently shortened — an approver reading "30 days" must not be
approving something else.

The default is the longest window the product documents (`90d`), so it rejects
nothing the console can produce: the request form offers 4h, 8h, 1d, 3d, 7d,
30d and 90d, and nothing longer. It exists for the API, which previously
accepted any value at all — including one large enough to overflow and land in
the past.

Set it lower where standing access should be shorter:

```bash
# Nothing longer than a working day.
export ACCESS_REQUEST_MAX_DURATION_HOURS=8
```

Whether a vault credential, a role and an application assignment should have
*different* ceilings is an open product decision; today one bound applies to
all three.

### Endpoint Agent Downloads

| Variable | Type | Default | Description |
|----------|------|---------|-------------|
| `AGENT_DOWNLOADS_DIR` | string | `deployments/downloads` | Directory of per-OS agent installers served at `/downloads/<file>` |

`GET /downloads/agent-manifest.json` lists what that directory actually holds,
one entry per platform with a URL and a SHA-256. The end-user **Add a device**
wizard reads it: a platform with an entry gets a download button, a platform
without one is told the installer comes from its administrator. Nothing is
advertised that is not on disk.

The extension decides the platform — `.msi`/`.exe` → Windows, `.pkg`/`.dmg` →
macOS, `.deb`/`.rpm` → Linux, `.apk` → Android — so populating it is a copy:

```bash
# Every artifact from an agent release, into the directory the service serves.
TAG=agent-v1.2.0
mkdir -p /var/lib/openidx/downloads
gh release download "$TAG" --repo <owner>/<repo> \
  --pattern 'OpenIDX-*.msi' --pattern '*.deb' --pattern '*.rpm' \
  --pattern install.sh --pattern 'SHA256SUMS*' --clobber \
  --dir /var/lib/openidx/downloads

# Point access-service at it.
export AGENT_DOWNLOADS_DIR=/var/lib/openidx/downloads
```

The agent's install scripts install only what the release's `SHA256SUMS`, in the
same directory, lists with a matching SHA-256.

Several installers for one platform may sit side by side (an older release
left behind, an MSI and an EXE, a deb and an rpm). The manifest advertises one:
the highest version parsed from the filename (`OpenIDX-0.5.0.msi`,
`openidx-agent_0.5.0_amd64.deb`, `openidx-agent-v1.46.0-….apk`); at the same
version Windows prefers `.msi` over `.exe`, macOS `.pkg` over `.dmg`, and Linux
the x86-64 `.deb`, then the x86-64 `.rpm`, then the ARM packages. Every file
stays downloadable by its own name.

Use an absolute path outside the source checkout. The default is relative to
the service's working directory, and on a host that runs the services from a
repo checkout that directory is untracked and is emptied by `git clean -fdx` or
a re-clone.

The `agent-v*` release publishes the Windows MSI plus `.deb` and `.rpm` for
amd64 and arm64. There is no macOS or iOS client to download; the wizard says
so rather than sending users to ask for one.


## Where the other settings live

These are real settings. They are not environment variables, and this section
exists because looking for one and not finding it is what made the previous
version of this page grow rows the product never had.

| Setting | Where it lives |
|---|---|
| Minimum password length | Admin console → Settings → Security. One setting for the install, 12 by default and never below 8. It applies wherever a password is set: the profile page, a change asked for at sign-in, a reset link, an invitation and an administrator. New passwords are also refused when they are among the most common ones, are based on the user name or address, or have appeared in a breach (`PASSWORD_BREACH_CHECK`). |
| Session idle timeout, absolute timeout, concurrent-session limit | The install's settings document (`system_settings`, key `system`): `security.idle_timeout` and `security.absolute_timeout` in seconds, and per application in `application_sso_settings`. Read by the session sweep, on every refresh, and by the console's idle-timeout dialog. A request through the access proxy counts as use of the sign-in it came from. `0` turns a timeout off; a value the document does not carry keeps the default, 30 minutes idle and 24 hours absolute. Admin console → Settings → Security shows them, but its Session Policies card does not save them yet. |
| Access, refresh and ID token lifetimes | Per OAuth client, on the application in Applications → the app. |
| OTP code length, lifetime, attempt ceiling | Admin console → Settings → SMS. Applied without a restart by the identity service's config watcher. |
| Certification campaign duration and reminders | Per campaign, when the campaign is created. |
| Directory sync interval and scope | Per directory, in Directories → the directory. |
| Audit retention and archival | Admin console → Audit → Archival. Per organization. |
| Database pool sizing | The `DATABASE_URL` query string (`pool_max_conns`, `pool_min_conns`, `pool_max_conn_lifetime`). |
| Redis password and database number | The `REDIS_URL` itself. |
| OAuth signing key | Generated on first start into `oauth_signing_keys`, encrypted with `ENCRYPTION_KEY`. Rotate with `POST /api/v1/admin/oauth/signing-keys/rotate`. |

The SMS settings and the OAuth signing key apply to every organization on the
install, as do the passwordless defaults, the OpenZiti controller connection and
the platform TLS certificate. Only an administrator of the default
organization can change them: a user with the `admin` or `super_admin` role in
the install's default organization, `00000000-0000-0000-0000-000000000010`,
signed in there. `DEFAULT_ORG_ID` does not change who that is. On a
single-organization install that is every administrator.

## Configuration file

The same keys can be set in `config.yaml`, found in `.`, `./configs` or
`/etc/openidx`. Nested keys use their dotted form. Environment variables win
over the file.

```yaml
environment: production
log_level: info
database_url: postgres://openidx:password@localhost:5432/openidx?sslmode=verify-full
redis_url: redis://:password@localhost:6379/0

oauth_issuer: https://openidx.example.com
cors_allowed_origins: https://app.example.com,https://admin.example.com
csrf_enabled: true

enable_rate_limit: true
rate_limit_requests: 100
rate_limit_window: 60

access_assignment_enforce: true
abac_enforce: enforce

webauthn:
  rp_id: example.com
  rp_origins: https://app.example.com

push_mfa:
  enabled: true
  fcm_credentials_file: /etc/openidx/firebase-service-account.json
```

There is no interpolation: `${SOMETHING}` in a config file is the literal
string, not the environment variable. Use environment variables directly for
anything that varies per deployment.

## Secrets management

### HashiCorp Vault / OpenBao

```bash
export VAULT_ADDR="https://vault.example.com"
vault login -method=oidc

vault kv put secret/openidx/database url="postgres://..."
vault kv put secret/openidx/encryption key="$(openssl rand -hex 16)"

export DATABASE_URL=$(vault kv get -field=url secret/openidx/database)
export ENCRYPTION_KEY=$(vault kv get -field=key secret/openidx/encryption)
```

The vault KEK can also be held in OpenBao directly rather than passed as
`VAULT_KEK` — set `BAO_ADDR`, `BAO_TOKEN` and `BAO_KEK_PATH`.

### Kubernetes

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: openidx-secrets
type: Opaque
stringData:
  DATABASE_URL: postgres://openidx:password@postgres:5432/openidx?sslmode=require
  REDIS_URL: redis://:password@redis:6379/0
  ENCRYPTION_KEY: <32 bytes>
  ACCESS_SESSION_SECRET: <32 bytes>
  AUDIT_CHAIN_SECRET: <32 bytes>
  VAULT_KEK: <32 bytes>
```

The Helm chart mounts the whole secret with `envFrom`, so every key in it
reaches every service.

## Startup validation

`APP_ENV=production` turns on `ValidateProduction`, which **refuses to start**
on any of:

- a missing or placeholder `ENCRYPTION_KEY`, `ACCESS_SESSION_SECRET`,
  `AUDIT_CHAIN_SECRET` or `VAULT_KEK`;
- an `ENCRYPTION_KEY` that is not exactly 32 bytes;
- `CORS_ALLOWED_ORIGINS=*`;
- `CSRF_ENABLED=false`;
- `DATABASE_SSL_MODE=disable`;
- the default administrator password still in place;
- `DEV_ADMIN_BYPASS=true` or `DEBUG_OTP_IN_RESPONSE=true`;
- `SMS_ENABLED=true` with `SMS_PROVIDER=mock`;
- an `ACCESS_PROXY_DOMAIN` that resolves to loopback — the temporary access
  links built from it would open the recipient's own machine.

It also **reports** every enforcement gate still in report mode, so the gap
between what the console displays and what the product enforces is visible at
startup rather than discovered later.

## Production checklist

- [ ] `APP_ENV=production`
- [ ] Secrets generated with `scripts/generate-secrets.sh`, not by hand
- [ ] `DATABASE_SSL_MODE=verify-full` and `REDIS_TLS_ENABLED=true`
- [ ] `CORS_ALLOWED_ORIGINS` and `AUDIT_STREAM_ALLOWED_ORIGINS` explicit, not `*`
- [ ] `CSRF_ENABLED=true`
- [ ] `ENABLE_RATE_LIMIT=true`
- [ ] The enforcement gates moved off `off` — in `observe` first, then `enforce`
- [ ] `OIDX_TRUSTED_PROXIES` set to the real proxies, so the client IP in the audit trail is the client's
- [ ] `ACCESS_PROXY_DOMAIN` set to a name an outside party can resolve, if temporary vendor access is used
- [ ] Tracing and audit forwarding pointed somewhere that is read
- [ ] `ENCRYPTION_KEY` backed up somewhere that survives the database
- [ ] Backups scheduled and a restore rehearsed

## Environment examples

### Development

```env
APP_ENV=development
LOG_LEVEL=debug
DATABASE_URL=postgres://openidx:devpassword@localhost:5432/openidx
REDIS_URL=redis://localhost:6379/0
ENCRYPTION_KEY=0123456789abcdef0123456789abcdef
```

### Production

```env
APP_ENV=production
LOG_LEVEL=info
DATABASE_URL=postgres://openidx:CHANGE_ME@prod-db.example.com:5432/openidx?sslmode=verify-full
DATABASE_SSL_MODE=verify-full
REDIS_URL=rediss://:CHANGE_ME@prod-redis.example.com:6380/0
REDIS_TLS_ENABLED=true
CORS_ALLOWED_ORIGINS=https://app.example.com,https://admin.example.com
AUDIT_STREAM_ALLOWED_ORIGINS=https://admin.example.com
CSRF_ENABLED=true
ENABLE_RATE_LIMIT=true
ACCESS_ASSIGNMENT_ENFORCE=true
ABAC_ENFORCE=enforce
ENCRYPTION_KEY=CHANGE_ME
ACCESS_SESSION_SECRET=CHANGE_ME
AUDIT_CHAIN_SECRET=CHANGE_ME
VAULT_KEK=CHANGE_ME
```
