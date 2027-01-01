# Authentication, sessions, limits and uploads

For operators and ASVS 5.0 level 2 reviewers (6.1.1-6.1.3, 7.1.1-7.1.3, 2.1.3, 5.1.1, 15.1.3).
Values are code defaults; configuration and the console's Security tab can change many of them.
The production Compose file sets other defaults for some: `RATE_LIMIT_REQUESTS` 600, `BOT_GATE` and `STEPUP_GATE` `enforce` (`deployments/docker/docker-compose.prod.yml`).
Settings reference: `docs/docs/deployment/configuration.md`, `internal/common/config/config.go`.

## 1. Sign-in pathways

"MFA evaluation" is `evaluateMFA`: enrolled factors, MFA policies, adaptive risk and remembered browser; external (vendor) users are always challenged with a strong factor (`internal/oauth/mfa_policy.go`).
"Session limit" is the concurrent-session check in section 3 (`internal/oauth/session_limit.go`).

| Pathway | Factors | Policy and risk | Session limit | Source |
|---|---|---|---|---|
| Password (`/oauth/login`) | Password, then a second factor when required | Bot gate, country block, risk, MFA evaluation, clientless device-trust gate | Yes | `internal/oauth/service.go` |
| Second factor (`/oauth/mfa-verify`) | TOTP, WebAuthn, push, SMS, email code, backup or bypass code, as offered | Only methods the evaluation offered | Yes | `internal/oauth/service.go` |
| Passkey, including native apps (`/oauth/passkey-*`, `/oauth/native/login-init`) | Passkey; with user verification it counts as two factors | Country block, MFA evaluation; a verified passkey is challenged further only by a policy that names methods without passkeys | Yes | `internal/oauth/handlers_passwordless.go`, `passwordless_mfa.go` |
| Magic link | Mailbox (one factor) | MFA evaluation; refused when a second factor, enrollment or denial applies | Yes | `internal/oauth/handlers_passwordless.go` |
| QR | Approval from a signed-in phone (one factor) | Country block, MFA evaluation. A further factor is one other than push | Yes | `internal/oauth/handlers_passwordless.go`, `internal/identity/passwordless.go` |
| Phone sign-in | Push approval with number match on an enrolled device (one factor) | Pinned to the push method; after approval, country block, MFA evaluation and clientless device-trust gate. A further factor is one other than push | Yes, at verification | `internal/oauth/passwordless_phone.go`, `passwordless_mfa.go` |
| Social provider | Provider sign-in, then a second factor when required | MFA evaluation | Yes, for a pending authorization request | `internal/oauth/social_login.go`, `external_signin_mfa.go` |
| Upstream SSO (OIDC) | Provider sign-in, then a second factor when required | MFA evaluation | Yes | `internal/oauth/sso_federation.go` |
| Existing browser session (`/oauth/authorize`) | Session cookie | Session live, `max_age`, application assignment gate, clientless device-trust gate | No new session | `internal/oauth/browser_session.go` |
| SAML IdP (SP- and IdP-initiated) | Existing browser session, or the sign-in page's methods | Off unless `SAML_IDP_ENABLED`; the same checks as `/oauth/authorize` for the service provider's application | As the method used | `internal/oauth/saml_sso.go` |
| Device flow | A signed-in user approves a user code (10 minutes) | User must still be active at redemption; the shared clientless client is refused | No session row is created | `internal/oauth/device_flow.go` |
| Refresh token | Refresh token, plus client secret if the client has one | User active, session live, reuse revokes the token family, family lifetime cap | No new session | `internal/oauth/service.go` |
| Client credentials | Confidential client secret | Registered scopes only | No session | `internal/oauth/service.go` |
| Token exchange | Confidential client and a live access token | Client must hold the grant; audience and revocation checked | - | `internal/oauth/token_exchange.go` |
| Entra external method (`/eam/`) | Second factor for an Entra sign-in | MFA evaluation; configured tenants only | - | `internal/oauth/eam.go` |
| API key (`oidx_`) | Bearer key, on services that enable it | `read:`/`write:` scope per resource, expiry, revocation | No session | `internal/common/middleware/middleware.go`, `internal/apikeys/service.go` |
| Endpoint agent | Enrollment token, or an access token with `agent.enroll`; then the agent's own token, plus a device signature, accepted once, when a key is registered: on reports, command results and diagnostics always, on the other agent routes from the first one the device signs | Revoked agents refused; enrollment quota | No session | `internal/access/agent_api.go`, `agent_auth.go`, `agent_request_signature.go` |
| AI agent (MCP) | OAuth client named by an active agent record | Per-organization allowlist | - | `internal/access/mcp_endpoint.go` |

- A SAML AuthnRequest is answered once, and only to the registered ACS URL (`internal/oauth/saml.go`, `saml_sso.go`).
- SAML messages signed with RSA-SHA1, or with a SHA-1 digest, are refused unless `SAML_ALLOW_SHA1=true` (`internal/oauth/saml_signing.go`).
- Application assignment is checked when a browser authorization code is issued (`internal/oauth/service.go`).
- With `OPENIDX_REQUIRE_DEVICE_TRUST_FOR_CLIENTLESS`, device trust is checked at the same point, so it covers every sign-in method and an existing browser session (`internal/oauth/clientless_device_gate.go`).
- A session whose only factor was a security key without user verification can use a key as its second factor, at sign-in or step-up, only when the authenticator verifies the user. After a phone or QR sign-in, neither a further sign-in challenge nor step-up offers or accepts push (`internal/oauth/acr.go`, `stepup_key_factor.go`).

Password rule (`internal/identity/password_rules.go`): a minimum length (12 by default, set in the console, never below 8), a list of common passwords, a check against the username, the email address and the product name, and an optional check against known breaches (`PASSWORD_BREACH_CHECK`). There is no character-class rule.

## 2. Rate limits, lockout and bot gate

| Control | Default | Source |
|---|---|---|
| Request limit per client address | 100 per 60 s (`RATE_LIMIT_REQUESTS`, `RATE_LIMIT_WINDOW`) | `internal/common/middleware/ratelimit.go` |
| Sign-in tier: password login, phone init, MFA verify and send, step-up verify, magic link, token, identity login/forgot/reset/change-password | 20 per 60 s (`RATE_LIMIT_AUTH_*`) | same |
| Redis unavailable | Sign-in tier: per-replica local counter for up to 60 s, then 503. Other routes: allowed | `ratelimit.go`, `ratelimit_fallback.go` |
| Per username on `/oauth/login` and `/eam/` | Off (`RATE_LIMIT_PER_USER`) | `internal/common/middleware/ratelimit_username.go` |
| Status polls (push, QR) | Not counted | `ratelimit.go` |
| Account lockout | 5 failures, 15 minutes (Security tab) | `internal/identity/service.go` |
| TOTP lockout | 5 failures, 15 minutes | `internal/identity/service.go` |
| Email/SMS code | 5 minutes, 3 attempts, 5 codes per hour | `internal/identity/otp.go` |
| Phone call code | 5 minutes, 3 attempts | `internal/identity/phone_call_mfa.go` |
| Magic link request | 3 per address per 10 minutes; 5 per account per hour; link lasts 15 minutes | `handlers_passwordless.go`, `internal/identity/passwordless.go` |
| Bot gate | `BOT_GATE=off`; `observe` or `enforce` asks for a challenge after 5 failures per typed username in 15 minutes, or on a low edge score | `internal/botgate/botgate.go` |

How lockout by another person is limited:

- The lock expires by itself.
- The per-address sign-in limit slows a single source.
- With `BOT_GATE=enforce`, a typed name with repeated failures is challenged before the password is checked; with no challenge verifier configured it waits out the window (`internal/botgate/botgate.go`).
- A wrong password given as re-authentication proof, or as the current password of a password change, counts against the same lockout, and a locked account is refused (`internal/identity/factor_proof.go`, `password_change.go`).

The client address depends on the trusted proxy configuration (`internal/common/middleware/trustedproxies.go`).

## 3. Sessions

| Item | Default | Source |
|---|---|---|
| Browser idle timeout | 30 minutes; 0 turns it off | `internal/oauth/session_policy.go` |
| Browser absolute timeout, from sign-in | 24 hours; 0 turns this sweep off | `session_policy.go`, `session_worker.go` |
| Expiry sweep | Every 60 s, using the global values | `internal/oauth/session_worker.go` |
| Activity that resets idle | Code exchange, refresh, access proxy use | `internal/oauth/service.go`, `internal/access/proxy_login_activity.go` |
| Console | Signs out after the idle timeout in the browser | `web/admin-console/src/components/layout.tsx` |
| Single sign-on cookie | 24 hours | `internal/oauth/browser_session.go` |
| Access token | 1 hour, per client; ceiling 7 days | `internal/oauth/service.go`, `internal/revocation/revocation.go` |
| Native clients | Idle = refresh token lifetime (30 days desktop, 14 phone); absolute = 90-day family cap | `session_policy.go`, `internal/migrations/sql_v187.go` |
| Concurrent sessions | 10, `terminate_oldest`; also `deny_new`, `prompt_user`; per application override | `session_policy.go` |
| Published application (proxy) route | Idle 900 s, absolute 43200 s, per route | `internal/access/service.go` |
| Privileged (PAM) session | Maximum 8 hours; idle timeout off; per organization | `internal/pamgrant/pamgrant.go`, `internal/access/pam_policy.go` |
| Step-up freshness | 15 minutes (`STEPUP_MAX_AGE`, or the Security tab's reauthentication interval); gate `STEPUP_GATE`, `off` by default | `internal/stepup/window.go`, `config.go` |

Who can end sessions:

| Actor | Action | Source |
|---|---|---|
| User | List own sessions; end one of them | `internal/identity/service.go` |
| User | `POST /oauth/logout-all`: all own sessions and refresh tokens | `internal/oauth/service.go` |
| User or relying party | `/oauth/logout`: ends the identified user's sessions and refresh tokens. A `GET` from a signed-in browser asks for confirmation, unless it carries an ID token of that person or a bearer token | `internal/oauth/service.go`, `logout_confirm.go` |
| User at the session limit | Choose a session to end (`/oauth/force-login`) | `internal/oauth/service.go` |
| Admin, operator | End any session in the organization | `internal/identity/service.go` |
| Admin | End one session or all of a user's sessions | `internal/admin/sessions.go` |
| System | Idle, absolute and native-lifetime sweeps; session limit eviction; received shared signals | `internal/oauth/session_worker.go`, `session_limit.go`, `ssf_receiver.go` |

How lifetimes relate:

- Ending a session revokes its refresh tokens, and the refresh grant requires a live session (`internal/oauth/session_policy.go`).
- Refreshing does not extend the absolute timeout, which counts from sign-in.
- An access token is self-contained until it expires unless a revocation check covers it.
- Disabling an account ends its sessions and refresh tokens, whichever path disables it (`internal/common/sessionend`).

With other systems:

| Relation | What happens | Source |
|---|---|---|
| Upstream OIDC provider, social provider | The OpenIDX session is independent after sign-in. Its lifetime does not follow the provider's session, and signing out of OpenIDX does not sign out of the provider | `internal/oauth/sso_federation.go`, `social_login.go` |
| Applications using OIDC | A session that ends is announced to clients with a registered `back_channel_logout_uri`. Others keep their own session until it ends by their rules | `internal/oauth/backchannel_logout.go`, `internal/common/sessionend` |
| Applications using SAML | Single logout, for service providers with a logout address | `internal/oauth/saml_slo.go` |
| Applications behind the access proxy | Per-route idle and absolute limits | `internal/access/service.go` |

### Comparison with NIST SP 800-63B-4 reauthentication

This is a comparison, not a compliance claim.

| Level | NIST overall / inactivity | OpenIDX browser default (24 h / 30 min) |
|---|---|---|
| AAL1 | 30 days / none required | Shorter |
| AAL2 | 24 hours / 1 hour (recommended) | Within both values |
| AAL3 | 12 hours / 15 minutes | Longer than both; an operator would have to lower them |

Native clients use 30 or 14 days idle and 90 days overall, longer than the AAL2 values. They are bound to the client, not to the browser policy.

## 4. Uploads

Request body limits per service (`cmd/*/main.go`): oauth, governance, audit 1 MiB; provisioning, admin API 5 MiB; identity 10 MiB; access 16 MiB on its own API routes (recording chunks have their own). A proxy in front may set a lower or higher limit (`deployments/`).

| Feature | Type accepted | Size limit | Source |
|---|---|---|---|
| User import | CSV file | 10 MiB request | `internal/identity/service.go` |
| Network resource import | CSV body or file | First 2 MiB is read | `internal/access/network_resources_handlers.go` |
| Platform and BrowZer certificates | PEM certificate and private key, parsed before use | 16 MiB request | `internal/access/platform_certs.go`, `browzer_config.go` |
| PAM import (RDM) | JSON export in a JSON body | 16 MiB request; 5000 objects | `internal/access/pam_import.go` |
| Windows application discovery | JSON report in a JSON body | 16 MiB request | `internal/access/windows_apps_launch.go` |
| Remote support recording | WebM or MP4 video, checked by its first bytes | 50 MiB per chunk; 32 GiB per session | `internal/access/remote_support_recording.go` |
| Agent posture report | JSON | 4 MiB read | `internal/access/agent_api.go`, `agent_device_key.go` |
| Agent diagnostics | Diagnostic bundle | 64 KiB | `internal/diagnose/bundle.go` |
| Agent command artifact | Base64 in JSON | 8 MiB artifact | `internal/access/agent_commands.go` |
| SAML service provider metadata | XML text in a JSON field | 1 MiB request | `internal/oauth/saml_sp.go` |

Rules that hold for every upload:

- The file name and extension a client sends are not used to choose a storage path or a type. Content is parsed, or for a recording recognised by its first bytes.
- No upload is unpacked: archives are not an accepted type, so there is no unpacked size to bound. The one compressed input, a SAML redirect message, is bounded after inflation (`internal/oauth/saml.go`).
- Content that does not parse is refused and not stored. There is no malware scan; a file is not executed or rendered by the server.
- Recordings are served back with a fixed media type and as a download.

SCIM bulk is not supported (`internal/provisioning/scim_handlers.go`).

## 5. Global limits, per-user limits and costly operations

| Limit | Scope | Default | Source |
|---|---|---|---|
| Request rate | Client address, partitioned by organization | Section 2 | `internal/common/middleware/ratelimit.go` |
| Requests in flight (`ADMISSION_MAX_INFLIGHT`) | Service process | 0 (off) | `internal/common/middleware/admission.go` |
| Cost budget (`RATELIMIT_COST_MODE`, `_BUDGET`) | Organization | `off`, 0 | `internal/common/middleware/ratelimit_cost.go` |
| Concurrent sessions | User | 10 | `internal/oauth/session_policy.go` |
| One-time codes and magic links | User or address | Section 2 | section 2 sources |
| Device enrollment tokens (`AGENT_ENROLLMENT_QUOTA_PER_HOUR`) | Organization | 100 per hour | `internal/common/config/config.go` |
| Access request duration (`ACCESS_REQUEST_MAX_DURATION_HOURS`) | Request | 2160 hours | `config.go` |
| PAM exclusive checkout | Entry | One holder at a time; the lease lasts 15 minutes | `internal/access/pam_checkout_control.go` |
| Secret reveal lease (`VAULT_REVEAL_LEASE_TTL_SECONDS`) | Reveal | 300 seconds | `internal/common/config/config.go`, `internal/vault/store.go` |
| Uses of a fleet enrollment token (`max_uses`) | Token | No cap unless set; other enrollment tokens work once | `internal/access/agent_api.go` |
| SCIM list results | Request | 200 | `internal/provisioning/scim_handlers.go` |

| Costly operation | What bounds it | Source |
|---|---|---|
| Password verification (Argon2id, memory-heavy) | Sign-in rate tier; cost class 5 | `ratelimit_cost.go`, `internal/common/pwhash` |
| Token issuance, sign-in and second-factor steps | Cost class 5 | `ratelimit_cost.go` |
| Analytics, reports, audit search, bulk operations, campaigns | Cost class 10 | `ratelimit_cost.go` |
| Imports | Sizes in section 4 | section 4 sources |
| Calls to Ziti and Guacamole | 8 s timeout and circuit breaker | `config.go` |
| Calls to AI providers | 60 s timeout | `config.go` |

A caller's own timeout: a service stops reading a request and writing its answer after a fixed time set per service (15 seconds each in the OAuth service, `cmd/oauth-service/main.go`). Work that can take longer, such as bulk operations and directory synchronisation, runs in the background and is asked about by its id. A caller that gives up first can repeat a read; a write it repeats may be applied twice unless the resource has a unique key.

Cost classes only refuse requests when a budget is set and the mode is `enforce`.

## Not covered

- The general request limiter counts by client address (and optionally typed username), not by signed-in account.
- Admission control and the organization cost budget are off until configured.
- Controls differ between pathways; section 1 lists what each runs. Browser session limits apply to browser sessions; device flow tokens follow the token lifetimes in this document.
- The remember-me duration and bind-to-IP settings are stored, but no sign-in or session check applies them.
- The expiry sweep does not use per-application timeout overrides.
- No sign-in through an upstream SAML identity provider.
- Uploads have no malware scanning and no per-user storage quota.
