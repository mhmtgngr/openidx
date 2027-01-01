# OpenIDX Threat Model

> **Audience:** security reviewers, auditors, and operators deciding whether
> and how to deploy OpenIDX. **Scope:** the whole platform — the eight Go
> services, the APISIX edge, the OpenZiti overlay, the PAM broker path
> (Guacamole/wasm-SSH/SSH-CA), session recordings, the credential vault, the
> audit pipeline, and the endpoint agents. Every mitigation cited here points
> at code or CI that exists on this commit; nothing below is aspirational.
> If you find a claim the code no longer backs, that is a bug in this
> document — fix the document or the code, never let them disagree.
>
> Companion documents: [SECURITY-TENANCY.md](./SECURITY-TENANCY.md) (the
> tenant boundary in depth), [SECURITY-HARDENING.md](./SECURITY-HARDENING.md)
> (the enforced production config gates),
> [COMPLIANCE-CONTROL-MAPPING.md](./COMPLIANCE-CONTROL-MAPPING.md)
> (SOC 2 / ISO 27001 mapping), and the recurring controls in
> [`docs/evidence/`](https://github.com/mhmtgngr/openidx/tree/main/docs/evidence).
> Nothing here has been verified externally yet: no penetration test has
> been run ([#959](https://github.com/mhmtgngr/openidx/issues/959)).

---

## 1. System overview and trust boundaries

OpenIDX is self-hosted: the operator runs everything below. One deployment
serves many organizations (tenants), isolated at the database.

```mermaid
flowchart LR
    subgraph Internet["Untrusted: Internet"]
        B[Browser: admin console,<br/>user portal, OAuth pages]
        AG[Agents: desktop Go agent,<br/>Android agent]
    end

    subgraph Edge["TB1: Edge"]
        AP[APISIX proxy]
    end

    subgraph Core["TB2: Service network"]
        ID[identity :8001]
        GOV[governance :8002]
        PROV[provisioning :8003]
        AUD[audit :8004]
        ADM[admin-api :8005]
        OA[oauth :8006]
        GW[gateway :8088]
        ACC[access]
    end

    subgraph Data["TB3: Data plane"]
        PG[(PostgreSQL<br/>FORCE RLS)]
        RD[(Redis)]
        ES[(Elasticsearch)]
        REC[(Recording store<br/>fs / S3, AEAD)]
    end

    subgraph Overlay["TB4: OpenZiti overlay"]
        ZC[Ziti controller]
        ZR[Edge routers]
    end

    subgraph Broker["TB5: PAM broker segment"]
        GD[guacd RDP/VNC/SSH]
        WS[wasm-ssh]
    end

    subgraph Targets["Customer infrastructure"]
        SRV[Servers, databases,<br/>internal apps]
    end

    B --> AP --> ID & GOV & PROV & AUD & ADM & OA & GW & ACC
    AG -- mTLS dial --> ZR --> ZC
    Core --> PG & RD
    AUD --> ES
    ACC --> GD & WS
    ACC --> REC
    GD & WS --> SRV
    ZR --> SRV
    GW -- admin API --> AP
    ACC -- mgmt API --> ZC
```

Trust boundaries, from least to most trusted:

| # | Boundary | What crosses it | Primary control |
|---|---|---|---|
| **TB1** | Internet → APISIX edge | All user/API traffic | TLS, security headers, rate limiting, CSRF, CORS gates (`ValidateProduction()` refuses wildcard CORS / disabled CSRF in prod). One deliberate exception: the OAuth/OIDC *protocol* endpoints (token, introspect, revoke, userinfo, device flow, DCR, discovery, JWKS) answer `Access-Control-Allow-Origin: *` because a public client on a relying party's origin must reach them and `*` can never carry cookies (`middleware.OAuthCORS`, `OAUTH_PROTOCOL_CORS_WILDCARD`); the session-carrying login/MFA/consent surface follows `CORS_ALLOWED_ORIGINS` like every other service |
| **TB2** | Edge → Go services | Authenticated requests | RS256 JWT verification (JWKS), role checks per route, org resolution per request |
| **TB3** | Services → data plane | SQL, cache ops, audit events | **FORCE row-level security** on every tenant table; parameterized queries; `tools/orgscope` merge-blocking linter |
| **TB4** | Endpoints → Ziti overlay | mTLS dials to dark services | Ziti PKI (per-identity certs), dial policies derived from app assignments; services have **no public listener** |
| **TB5** | access-service → PAM broker | Proxied RDP/VNC/SSH with injected credentials | Vault checkout (step-up-gated), broker-side credential injection, full session recording |
| **TB6** | Anyone → tenant data of another org | Nothing, by design | `org_id` stamped on the pooled connection at checkout (`internal/common/database/rls.go`); fail-closed — no org context ⇒ zero rows |

The **security spine** every access request walks: *authentication*
(OAuth2/OIDC + MFA + risk) → *assignment* (`internal/appaccess` — the single
predicate) → *enforcement* (proxy route / Ziti dial policy / PAM grant) →
*session control* (revocation markers, kill switch) → *audit* (HMAC-chained
events). The platform invariant is **display == enforcement**: any access a
UI shows must be the access the enforcement points grant
([display = enforcement](https://github.com/mhmtgngr/openidx/blob/main/docs/evidence/display-equals-enforcement.md)).

## 2. Assets

| # | Asset | Where it lives | Loss impact |
|---|---|---|---|
| A1 | Password hashes, TOTP seeds, WebAuthn credentials, push-device bindings | PostgreSQL | Account takeover across a tenant |
| A2 | OAuth tokens & sessions (access ≤1 h, refresh long-lived) | Signed JWTs client-side; session + revocation state in Redis/PG | Impersonation until expiry/revocation |
| A3 | Privileged credentials & SSH CA private key | `vault_secrets` (envelope-encrypted, §4.6) | Direct compromise of customer servers |
| A4 | Session recordings (screen/terminal) | Filesystem or S3, per-chunk AEAD | Disclosure of everything privileged users saw/typed |
| A5 | Audit trail | PostgreSQL: `audit_events` and `unified_audit_events` (one HMAC chain per organization in each) + Elasticsearch | Undetectable abuse; failed audits |
| A6 | Tenant separation itself | PostgreSQL RLS policies | Cross-org data breach — the worst case for a shared install |
| A7 | Ziti PKI, service/dial policies | Ziti controller | Network access to every dark service |
| A8 | Platform secrets: JWT signing key, vault/recording KEKs, DB and APISIX admin credentials | Operator's secret store / env / OpenBao | Platform-wide forgery or decryption |

## 3. Adversaries considered

1. **Internet attacker** — no credentials; phishing, credential stuffing,
   token theft, vulnerability exploitation at TB1.
2. **Authenticated end user** — valid account in one org; tries to reach
   apps/servers beyond their assignments or another tenant's data.
3. **Tenant admin** — full rights in their org; tries to cross TB6 or
   erase their own tracks.
4. **Malicious/compromised privileged user** — has PAM grants; tries to
   exfiltrate vault secrets, disable recording, act unattributably.
5. **Infrastructure-level attacker** — reads a stolen disk/backup, or
   compromises Redis or a single service container.
6. **Supply-chain attacker** — poisons a dependency or the build.

Out of scope: a fully compromised PostgreSQL superuser or host root on the
database node (they can disable RLS), physical attacks, and availability
attacks beyond basic rate limiting. Operators needing those assurances get
them at the infrastructure layer (disk encryption, managed DB, DDoS
protection).

## 4. Component analysis (STRIDE)

Each subsection: what can go wrong → what the code does about it.
**Evidence** paths are the load-bearing implementations and their tests.

### 4.1 Authentication (identity + oauth services)

| Threat | Vector | Mitigation |
|---|---|---|
| Spoofing | Credential stuffing, password spraying | Argon2id (bcrypt verified for legacy hashes) via `internal/common/pwhash`; rate limiting; login-anomaly detection; risk scoring adds **+70** when the source IP is on a configured threat list (`internal/risk/service.go` factor `ip_threat_list`), pushing straight past the MFA step-up threshold (≥ 70, `internal/oauth/mfa_policy.go`) |
| Spoofing | Phishing OTPs | WebAuthn/FIDO2 (origin-bound, unphishable) as first-class factor; push MFA with anti-phishing number |
| Spoofing | A TOTP code that was seen or relayed (over a shoulder, in a proxy log, by a phishing page) used again inside its window | A TOTP code is accepted once. Each credential records the time step it last accepted (`mfa_totp.last_step`, migration v207), and `VerifyTOTP` accepts a code only for a later step, in the `UPDATE` that records it, so two requests carrying one code admit one. The same write re-checks the lockout (five wrong codes, fifteen minutes), so guesses sent together cannot outrun it: a right code that arrives as concurrent failures lock the factor is refused. Sign-in, step-up (and so the step-up gate at PAM launch) and the self-service routes all verify through it; enrollment records the step of its confirming code. A hardware token's TOTP and HOTP codes are spent, and its lockout re-checked, the same way through its counter (`internal/identity/totp_replay_testdb_test.go`, `internal/oauth/totp_replay_testdb_test.go`, `internal/identity/lockout_race_testdb_test.go`) |
| Spoofing | Seeded default admin (`admin` / documented password) left in place | **Startup gate**: in production, identity and oauth refuse to boot while the seeded admin (fixed UUID, migration v10) still matches the shipped hash and is enabled — `internal/identity/default_admin_gate.go`, called from both `cmd/identity-service` and `cmd/oauth-service` |
| Tampering | Forged tokens | RS256 asymmetric signing, keys published via JWKS; services verify, never share the private key |
| Tampering | A signed-in user who is not an administrator, or a credential that holds no role, rewrites the organization's OAuth clients (redirect URIs, secret, `api_access`), SAML service providers or SSF streams | The oauth-service's management APIs need the `admin` or `super_admin` role behind their authentication (`requireAdminRole`, `internal/oauth/service.go`); `internal/oauth/management_admin_gate_testdb_test.go` drives every route through the real route table. Dynamic client registration is opened by the initial access token instead and cannot set `api_access` |
| Elevation | Signing in through a social provider (`/oauth/social/callback`) or an enterprise identity provider (`/oauth/callback`, the console's SSO buttons) with a second factor enrolled or an MFA policy in force, so that control of the external account alone is enough | Both ask `evaluateMFA`, the password login's decision (`internal/oauth/external_signin_mfa.go`): a user it would challenge continues to the login page's second-factor step with an MFA session pinned to the offered methods, which `/oauth/mfa-verify` completes; a policy's ended grace period and a risk denial are refused; no code or token is issued before. The social callback's token response without a pending request is only for a user who needs nothing more (`internal/oauth/external_signin_mfa_testdb_test.go`) |
| Elevation | A stolen access token links an account of the thief's as a way to sign in, or unlinks one | Linking (`POST /oauth/social/link/:id/start`) and unlinking (`DELETE /users/me/identity-links/:id`) need the password, or a current TOTP code, on an account that has either, as a factor change does; unlinking removes the link the social sign-in reads, not only the one the profile lists (`internal/oauth/social_link_proof_testdb_test.go`, `internal/identity/identity_link_proof_testdb_test.go`) |
| Tampering | A signed-in user who is not an administrator, or a credential that holds no role, rewrites the organization's OAuth clients (redirect URIs, secret, `api_access`), SAML service providers or SSF streams | The oauth-service's management APIs need the `admin` or `super_admin` role behind their authentication (`requireAdminRole`, `internal/oauth/service.go`); `internal/oauth/management_admin_gate_testdb_test.go` drives every route through the real route table. Their writes take the admin API's step-up gate (`STEPUP_GATE`, `managementStepUp`; `internal/oauth/management_stepup_testdb_test.go`). Dynamic client registration is opened by the initial access token instead and cannot set `api_access` |
| Tampering | A signed-in user who is not an administrator, or a credential that holds no role, rewrites the organization's OAuth clients (redirect URIs, secret, `api_access`), SAML service providers or SSF streams | The oauth-service's management APIs need the `admin` or `super_admin` role behind their authentication (`requireAdminRole`, `internal/oauth/service.go`); `internal/oauth/management_admin_gate_testdb_test.go` drives every route through the real route table. Their writes take the admin API's step-up gate (`STEPUP_GATE`, `managementStepUp`; `internal/oauth/management_stepup_testdb_test.go`). Dynamic client registration is opened by the initial access token instead, registers clients only in the organization `DCR_ORG_ID` names (`internal/oauth/dcr_org_testdb_test.go`), and cannot set `api_access` |
| Elevation | MFA fatigue / bypass | Risk-based step-up; number-matching push; per-secret step-up re-required at vault reveal (§4.6) |
| Spoofing | Guessing an SMS or email code with guesses sent together, each reading the attempt count before any is counted | A challenge counts a guess, and refuses it at `max_attempts`, in the one `UPDATE` that counts it, before the code is compared; the challenge is spent by a conditional status change, so the right code verifies once. The sign-in's and step-up's SMS and email steps and the self-service routes share the verifier (`internal/identity/otp_attempts_testdb_test.go`, `internal/oauth/otp_attempts_testdb_test.go`) |
| Elevation | A stolen access token turns off its owner's second factor, points it at an authenticator of the thief's, adds one of the thief's own, or changes the account's address and resets the password | A self-service change to one's own second factors carries proof from the account holder in the same request: the password, or where the change removes or replaces the TOTP credential, a current code from it (`internal/identity/factor_proof.go`). That covers disabling MFA, removing or replacing TOTP, removing a passkey, push device, SMS, email or phone-call factor, regenerating backup codes, remembering a browser, and adding any factor to an account that has one. A wrong password counts against the sign-in lockout. A first factor on an account with none needs no proof. Changing the account's address needs the password and leaves the new address unverified. A device enrollment's push ticket binds a first factor only. An administrator's resets (bypass codes, set-password, hardware-token unassign) stay admin-only routes (`internal/identity/factor_proof_testdb_test.go`) |
| Spoofing | Anyone names a public client -- the seeded admin console, whose tokens OpenIDX's APIs accept -- at the client credentials grant and is issued an access token | The client credentials grant, like token exchange, admits only a confidential client that presents its secret (`authenticateConfidentialClient`, `internal/oauth/client_auth.go`; `internal/oauth/client_credentials_testdb_test.go`); dynamic registration refuses a public client for either grant |
| Elevation | Whoever holds a user's access token -- the application it was issued to, or anyone it leaked to -- trades it through token exchange (RFC 8693) for a token of another application carrying the user's roles, or keeps it alive past its expiry or its revocation | Token exchange admits only a confidential client registered for the grant that presents its secret; issues a token only for the client itself or an audience an administrator listed for it (`token_exchange_audiences`); refuses a revoked subject or actor token; and issues no more than the subject token had: its organization and roles, a subset of its scope, OpenIDX API access only if the client has it too, no life past its expiry, and its grant time, so the user's revocation cutoff reaches both (`internal/oauth/token_exchange.go`, `internal/oauth/token_exchange_testdb_test.go`) |
| Info disclosure | A directory integration's credential (LDAP or Active Directory bind password, Azure AD client secret, HR system API key) read from the database, a backup or the directory API | Sealed with `ENCRYPTION_KEY` before it is stored, and never returned: reads carry `bind_password_set`, `client_secret_set` or `api_key_set` in its place (`internal/directory/secrets.go`, `internal/admin/service.go`). Only the connection test, the diagnostics, the sync jobs and the login pass-through open it, and one the service cannot open is refused, not sent. An update that leaves it out keeps it only for the same target (host, port, bind DN, TLS and referral settings; tenant and client; HR endpoint), and a sealed value from a client is refused, so the API opens none for a server of the caller's choosing. admin-api seals values earlier releases stored in plaintext when it starts (`SealStoredSecrets`). admin-api, identity-service and oauth-service need the same `ENCRYPTION_KEY` |
| Info disclosure | WebAuthn challenge replay across replicas | Challenges in Redis with 5-minute TTL (`internal/identity/webauthn.go`), in-memory fallback only for single-replica dev |
| DoS / Elevation | An unauthenticated `GET /oauth/magic-link-verify` makes the server bcrypt-compare the token with every pending link in the install (a quarter of a second each), and a link sent for one organization completes a sign-in to another organization's application | A link is found by the SHA-256 of its token (`magic_links.token_lookup`, migration v208) through a unique index, in the organization the request resolved to, and only that row is bcrypt-compared; the pending sign-in must be for an application of the same organization, checked before the link is looked at, and the link is sent to its organization's own host. Links sent before v208 are not found and are asked for again. The magic-link and QR switches are one installation-wide row that only a platform administrator writes (`internal/oauth/magic_link_lookup_testdb_test.go`) |
| Repudiation | "I never logged in" | Every auth decision lands in the HMAC-chained audit stream (§4.8) |

Evidence: `internal/identity/`, `internal/oauth/`, `internal/risk/`
(`scorer_ip_threat_test.go`), `internal/identity/default_admin_gate_test.go`,
`internal/identity/webauthn_session_store_test.go`,
`internal/identity/totp_replay_testdb_test.go`.
`internal/admin/directory_credentials_testdb_test.go`,
`internal/directory/secrets_test.go`.

### 4.2 Sessions and revocation

| Threat | Vector | Mitigation |
|---|---|---|
| Spoofing | Stolen refresh token used after admin revokes the session | Admin revocation (single and revoke-all) writes `revoked_session:<id>` markers to Redis with a 30-day TTL; the oauth refresh grant checks the marker and refuses (`internal/admin/sessions.go`, `internal/oauth/service.go`) |
| Spoofing | Stolen **access** token | Bounded exposure: access tokens live ≤ 1 hour and are not re-checked per request (accepted residual risk R2, §5); the per-user **kill switch** exists for incidents — it severs IAM sessions, application sessions at the access proxy, PAM sessions, and Ziti dial ability together |
| DoS | Redis down ⇒ revocation silently ineffective | Marker publication failures are surfaced as warnings in the admin API response, not swallowed (`internal/admin/sessions_revoke_test.go` pins this) |
| Spoofing | Stolen access-proxy session cookie used after an admin revokes the session, or after the user's access is cut by any path | The proxy and forward-auth read the session's Redis blob and the user's revocation mark on every cookie request (`cookieSession`). A session dated before the user's mark is refused with `401`, its blob is deleted and its row marked revoked; a cookie that names no live session is cleared. A mark or blob that cannot be read is answered `503`, not forwarded, and the session is kept. Revoking one session deletes its blob through the hash the row stores; the idle window's refresh only rewrites a blob that still exists, and a delete Redis refuses is answered 503, not 200 (`handleRevokeSession`, `internal/access/proxy_session_revoke_testdb_test.go`, `internal/access/proxy_session_revocation_mark_testdb_test.go`) |
| Spoofing | A user whose access the kill switch cut keeps an application open through the access proxy | The kill switch ends the user's proxy sessions in every organization: rows marked revoked, blobs deleted, and the result reports `proxy_sessions_revoked`. The revocation mark it writes also refuses any session that survives a failed delete, and a session dated before the mark is refused on its next request (`executeKillSwitch`, `internal/access/kill_switch_proxy_sessions_testdb_test.go`) |
| Spoofing | An application behind the access proxy, or anyone reading its logs, replays a user's proxy session cookie or OpenIDX bearer on another route | The proxy removes OpenIDX's sign-in cookies (the proxy session, the pre-login and the single sign-on cookie) from the `Cookie` header it forwards, and removes a service token it authenticated the request with; the application's own cookies and `Authorization` pass unchanged. An OpenIDX access token is not a credential on a route: a request that presents one and no route session is refused with `401` (`credential_not_for_route`), and is not forwarded. Over TLS the cookies carry the `__Host-` prefix and only that name is read, so a page on a sibling host cannot plant one, and a sign-in completes only in the browser that started it. A session is bound to the host whose sign-in set its cookie, and the proxy, forward-auth and `/access/.auth/session` refuse it on any other host. Forward-auth answers `Cookie` and `Authorization` for the edge to copy in place of the caller's (`proxyRewrite`, `getSessionFromRequest`, `internal/access/proxy_credentials_testdb_test.go`) |

### 4.3 Tenant isolation (PostgreSQL, FORCE RLS)

| Threat | Vector | Mitigation |
|---|---|---|
| Info disclosure / tampering | Any query missing an org predicate | **FORCE row-level security** on every tenant table — applies even to the table owner; org stamped per pooled connection (`internal/common/database/rls.go`); fail-closed |
| Elevation | New code forgets the org scope | `tools/orgscope` static linter is **merge-blocking CI**; install-wide paths must carry an audited `//orgscope:ignore` with a justification (e.g. the vault checkout sweeper, `internal/vault/sweeper.go`) |
| Spoofing | Client-supplied `X-Org-ID` abuse | The header is **ignored** unless the caller is a platform admin (`PlatformAdminPredicate`: `super_admin` held in the default organization, `middleware.IsPlatformAdmin`), and every platform-admin cross-org resolution synchronously records a mandatory audit entry before the request proceeds (`internal/common/middleware/tenant_resolver.go`) |
| Elevation | An organization's administrator creates a role named `super_admin` in their own organization to pass as a platform admin | A platform admin is `super_admin` held in the default organization, read from the token's signed `org_id` (`internal/common/middleware/tokenorg.go`); the identity API refuses the role name outside the default organization |
| Elevation | A token or API key of one org presented to a request scoped to another (`X-Org-Slug`, or the default-org fallback) | Access tokens carry `org_id` and API keys their org; every API validator refuses a credential for another org (403) unless its holder is a platform admin, and refuses a token without `org_id` (401). A platform admin's `X-Org-Slug` crossing is audited like `X-Org-ID`'s where the resolver runs after auth (`internal/common/middleware/tokenorg.go`) |
| Info disclosure / tampering | A tenant reads another organization's record or member list or creates organizations through the organization API, or reads and rewrites another's login-page branding, settings and custom domains through `/api/v1/tenants/{orgId}` (`organizations`, `organization_members` and the `tenant_*` tables span the install, outside RLS) | An organization's record and member list are read by its members and a platform admin only; its branding, settings and domains by the organization the request resolved to and a platform admin only; anyone else gets the `404` an unknown id gets, and only a platform admin creates an organization (`requireOrgMember`, `internal/organization/service.go`; `tenantOrgAllowed`, `internal/admin/tenant_branding.go`) |
| Elevation | An organization's owner or admin upgrades its plan, raises its limits or lifts its suspension through `PUT /api/v1/organizations/{id}` | Only a platform admin changes the plan, the status and the limits; an owner or admin may restate them as they are, and a request that would change one is refused whole with `403` naming the fields (`handleUpdateOrganization`, `internal/organization/service.go`) |
| Tampering | An organization's owner or admin lists another organization's users, or ids that name no user, as members in any role string; an admin demotes or removes the owners, or the last owner is removed | A member is a user of the organization (`users.org_id`) in `owner`, `admin` or `member`; another organization's user is answered as no user (`404`), and only a platform admin adds any user. Granting or changing the owner role needs an owner or a platform admin, and the last owner stays (`409`), checked under a lock on the organization's row (`handleAddMember`, `changeMembership`, `internal/organization/service.go`) |
| Spoofing / tampering | An organization's administrator claims a host they do not control -- the install's own sign-in host, or another organization's -- as a verified custom domain, so the public branding endpoint serves their logo, texts and custom CSS on the sign-in page at that host | A claim is verified only when the TXT record `_openidx-challenge.<domain>` holds `openidx-domain-verification=<the claim's token>`, looked up with a 5-second deadline; nothing in the request stands in for it. Unverified claims hold nothing, so a squatter cannot block the owner; one claim per domain can be verified (a partial unique index), and verifying removes other organizations' unverified claims (`handleVerifyTenantDomain`, `internal/admin/tenant_branding.go`; migration v206) |
| Info disclosure | A signed-in user, or another organization's operator or admin, reads the shared OpenZiti controller through the access service: every organization's services, configs, terminators, policies and sessions, the internal addresses behind them, and the install's user counts | Reading an organization's part of the fabric needs the operator tier; an install administrator sees the whole controller and anyone else what their organization owns, as the mirror tables record it. Reading what no organization owns -- routers, their policies, authentication policies, JWT signers, metrics, the AI ledger -- needs an install administrator, and the status probes count the organization's own objects and name no address (`internal/access/ziti_scope.go`). `internal/access/ziti_org_scope_testdb_test.go` drives each read through the real route table with tokens of each tier and of two organizations |
| Tampering | Another organization's admin changes the shared OpenZiti controller's objects by their controller id: the edge routers and their policies, authentication policies and JWT signers, raw configs (a host.v1 config decides where a service's traffic goes), another organization's sessions, terminators and BrowZer publication, the AI quarantine | Writes to what no organization owns need an install administrator; a write addressed by id reaches only the organization's own objects, and another organization's gets the `404` an unknown id gets, before the controller is touched (`internal/access/ziti_scope.go`). `internal/access/ziti_org_writes_testdb_test.go` drives each write through the real route table and checks what the controller heard |
| Info disclosure / tampering | An organization's admin runs the Relations & Integrity Doctor, which reads every organization's routes, applications and Ziti services under the RLS opt-out and repairs them: `?heal=safe` applies every safe repair across the install, and `/health/fix` one repair, including tearing a service that no route names off the controller | Both routes need an install administrator as well as the admin role (`platformOnly`, `internal/access/service.go`). `internal/access/health_doctor_platform_testdb_test.go` drives them through the real route table with tokens of two organizations |
| Tampering / elevation | An organization's admin gives another organization's Ziti service name, or one of the install's own, to a new service or to Ziti on a route; Add Service and the reconciler adopt the existing service by its name and re-point its host.v1 target and policies to the new claim | A name another organization or the install holds is refused wherever a name is given (`zitiServiceNameClaimed`), and the reconciler does not converge a name held by more than one organization (`dropContestedNames`, `internal/access/ziti_scope.go`, `ziti_reconciler.go`). `internal/access/ziti_service_name_claim_testdb_test.go` |
| Elevation | One organization's admin changes a setting every organization shares (SMS delivery, passwordless defaults, signing keys, the Ziti controller connection, the platform certificate) | Install-wide settings need an **administrator of the default organization**: `admin` or `super_admin` whose own organization, read from `users` rather than from the request, and whose credential's organization are both the canonical default organization, whatever `DEFAULT_ORG_ID` names (`internal/common/middleware/platform_admin.go`). Acting in other organizations needs more: `super_admin` held there (a platform admin) |

Evidence: [SECURITY-TENANCY.md](./SECURITY-TENANCY.md) (policy SQL shape,
known non-org-scoped tables), `internal/common/orgctx/`.

### 4.4 Access model and enforcement points (gateway, Ziti, portal)

| Threat | Vector | Mitigation |
|---|---|---|
| Elevation | User reaches an app they were never assigned | Single assignment predicate `internal/appaccess` consumed by portal display, proxy routes, and Ziti dial policies; enforcement rollout is flag-gated (`ACCESS_ASSIGNMENT_ENFORCE`) with a would-deny **assignment report** to run before flipping (residual R4 until flipped). Every publish path writes a published route and its application together; under enforcement a published route with no enabled application admits nobody, fail closed (`requires_application`, migration 272) |
| Spoofing | Direct connection to a protected service, bypassing policy | ZTNA services are **dark**: no public listener; reachable only via an authorized Ziti identity's mTLS dial; `tools/darkprobe` verifies both directions (authorized reaches, unauthorized cannot) |
| Spoofing | Caller forges its own provenance to the upstream (`X-Forwarded-User`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Ziti-Identity`, `X-Auth-Request-*`) | Both proxies own that header namespace: every one of them is **deleted from the outbound request before the verified values are written**, on the route path (`proxyRewrite`, `internal/access/service.go`) and the overlay path (`zitiProxyRewrite`, `internal/access/ziti.go`), spelled with hyphens or with underscores, as are the client's provenance headers, by name: `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Ssl`, `X-Forwarded-Scheme`, `X-Real-IP`, `X-Original-URL`, `X-Rewrite-URL` and `X-Original-Host`. So is every other `X-Forwarded-*` header a client sends, and the names applications trust from a proxy for identity or a client certificate: `Remote-User`, `Remote-Groups`, `Remote-Name`, `Remote-Email`, `X-Remote-User`, `X-WEBAUTH-USER`, `X-Authenticated-User`, `X-Authenticated-Groups`, `X-Client-Cert`, `X-Client-DN`, `X-SSL-Client-Cert`, `X-SSL-Client-DN`, `X-SSL-Client-Verify`, `SSL-Client-Cert`, `SSL-Client-Verify`, `SSL-Client-Subject-DN` and `SSL-Client-Issuer-DN`. A name outside these is passed on as sent. A route's `custom_headers` may set any of the names in this sentence and the one before it (on an overlay route hosted by access-service the hosting hop removes them again). Forward-auth does not do this removal: the edge forwards what it does not replace. Identity comes from the proxy session or the enrolled Ziti identity, never from the request; the client address comes from the resolved peer, never from the caller's claimed chain. A route's `custom_headers` cannot set an identity header: the route API refuses one and the proxy skips one stored before (`internal/access/proxy_credentials.go`). Forward-auth answers every identity header, empty where there is none, so the edge replaces the caller's copies. `internal/access/proxy_forwarding_test.go` and `internal/access/proxy_credentials_testdb_test.go` send forged sets through both proxies and assert on what the upstream receives |
| Spoofing | A page asking for the OpenIDX password is served on a proxied application's origin, where the application's script can read what is typed into it. Reached by a link to a proxied host's `/access/.auth/callback?login_session=` | The proxy serves no sign-in page on any host. The callback does not read a `login_session` and answers 400 without a `code` and `state`; on an application's host `/access/.auth/login` only redirects to `/oauth/authorize`, and `/access/.auth/callback` only exchanges the code and sets the host-only cookie (`internal/access/service.go`, `internal/access/proxy_no_credential_form_test.go`, `internal/access/proxy_flow_testdb_test.go`). Residual: an application can draw a look-alike form on its own origin; the proxy cannot prevent that |
| Spoofing | A sign-in code of one organization's person is sent to a host that organization does not serve. `access-proxy` is one OAuth client for the installation, and publishing or saving a route in any organization adds to its redirect URIs | The list is not enough: a code is issued and exchanged for this client only when the return address is the proxy's callback on one of OpenIDX's own hosts, or on the host of an enabled route of the signing-in person's organization; a route lookup that fails refuses, and a refusal is audited and not redirected (`internal/oauth/access_proxy_return.go`, `internal/oauth/access_proxy_return_testdb_test.go`). Publishing writes only a plain host name to the list (`internal/access/callback_address.go`). Residual: entries are never removed, and the first organization to route a host holds it |
| Spoofing | The purpose form on a proxied application's host (`/access/.auth/justify`) is answered by script on that origin | The form asks for no credential: one reason, bound in Redis to the proxy session and route (`internal/access/route_justification.go`). Residual: script on the application's origin can submit a reason itself, so the record proves the proxy session, not that the person wrote it |
| Spoofing | A `redirect_url` on the proxy's sign-in or sign-out link sends the browser to an attacker's site after a genuine sign-in | The proxy follows only a path on the same host, or an http(s) URL whose host is the access service's own or one of the organization's enabled route hosts, compared exactly; anything else lands on the entry point's default. The login checks the target when it stores it and the callback again when it follows it (`internal/access/redirect_target.go`, `internal/access/proxy_redirect_testdb_test.go`) |
| Spoofing | An organization's administrator creates a route on another organization's host, at a higher priority or under another spelling of the host, or with a `from_url` that merely contains it, and receives that host's requests, and the identity headers the proxy adds, at an upstream of their choosing | A route's host is `proxy_routes.host`, generated from `from_url` by `proxy_route_host()`, and a unique index over the enabled routes lets one route hold a host in the whole installation. The proxy, forward-auth, the BrowZer configuration and the edge routes match it exactly. Every API that can put a route on a host answers 409 when another enabled route serves it, and says nothing about another organization's route (migration v211, `internal/access/route_host.go`, `internal/access/route_host_testdb_test.go`). Residual: the first organization to route a host holds it; there is no proof of domain ownership |
| Elevation | A route that requires sign-in is linked to an upstream pool, and APISIX serves it from the pool without asking anyone: its require_auth, roles, groups, device trust and assignments stop applying | A pool-backed edge route that requires sign-in is rendered with a `forward-auth` plugin asking the access service's decide endpoint (`APISIX_FORWARD_AUTH_URI`) and a `/access/.auth/*` route for the sign-in flow; with no endpoint configured it is not rendered. One with an inline policy and no sign-in carries the plugin too, so its rule is judged. Every generated edge route removes the caller's identity headers first (`buildEdgeRoute`, `internal/access/edge_auth_testdb_test.go`). Decide applies the same assignment decision (`reachDecision`) and ABAC overlay (`abacGateAllows`, staged by `ABAC_ENFORCE`) the proxy applies (`handleAuthDecide`, `internal/access/context_evaluator.go`; `internal/access/abac_gate_testdb_test.go`) |
| Elevation | A user reaches a clientless (BrowZer) application they were never assigned, or reaches it from an untrusted device. The browser dials the overlay router directly, so the access proxy's forward-auth never sees the request and cannot apply the route's roles, groups, assignment or device trust | Two controls replace it. **Sign-in:** every BrowZer route signs in through one shared OAuth client, so `/oauth/authorize` resolves the application from the `redirect_uri`'s host (the route the sign-in returns to) and requires assignment for it through `internal/accessdecision`, the same decision the proxy takes; `RequireDeviceTrustForClientless` refuses an untrusted device wherever such a code is issued, after any sign-in method or from an existing browser session (`browzerRouteApp`, `internal/oauth/browzer_gate.go`; `clientlessDeviceGateAllows`, `internal/oauth/clientless_device_gate.go`). **Data plane:** the reconciler's per-application Dial policy is the floor; under `ACCESS_ASSIGNMENT_ENFORCE` it grants `#app-<id>`, and AllOf `[#app-<id>, #device-trusted]` when the route requires a trusted device, which only an enrolled device identity carries (`dialPolicyFor`, `internal/access/ziti_reconciler.go`). Residual: until `ACCESS_ASSIGNMENT_ENFORCE` is on (R4), the sign-in gate only records what it would refuse and the Dial policy also grants `#browzer-users`, without the `#device-trusted` requirement; and once signed in, a user is not judged again on each request, so a later change to the route's conditions applies at the next sign-in |
| Spoofing | A caller reaching an application through BrowZer sends `X-Forwarded-User`, `X-Auth-Request-User` or `Remote-User`, which the application trusts because it sits behind OpenIDX | Every location the generated BrowZer nginx configuration proxies from (hop, public vhosts, router) sets each identity header the proxy strips, and `Remote-User`, to empty, which nginx does by not sending it, and `X-Forwarded-For` to the peer's address; no request header is written from a caller's (`writeBrowZerCallerHeaders`, `internal/access/browzer_identity_headers_testdb_test.go`). BrowZer adds no identity of its own: an application behind it authenticates the user itself |
| Elevation | An organization's administrator writes route values that end a directive in the nginx configuration generated for BrowZer, which serves every organization: a server block for another organization's host, a location proxying elsewhere, or a file nginx refuses to load | Every generator reads its routes through `queryBrowZerRoutes`, which leaves out a route whose host, path, landing path or upstream is not a plain value and logs why (`internal/access/browzer_config_values.go`, `internal/access/browzer_config_values_testdb_test.go`) |
| Tampering | Rogue route/policy injection | APISIX admin API and Ziti management API are reachable only from the service network with dedicated credentials (operator-supplied; see hardening guide). The access service's own route API -- routes, upstream pools, route features, the proxy session list and revocation -- requires the admin role, reads included (`requireAdminRole`, `internal/access/ziti_settings_handlers.go`); `internal/access/route_session_admin_gate_testdb_test.go` drives each of them through the real route table as a plain user, a holder of the `operator` role and an admin |
| Elevation | A signed-in user below the tier the console shows a page at drives the routes behind it: takes control of a device through remote support, admits or removes a device, or reads other users' identities, sessions, devices, posture and the audit trail | Each of those routes is held to its page's tier (`internal/access/role_tiers.go`, the order of `web/admin-console/src/lib/roles.ts`): operator for Remote Support, Agent Fleet, Devices, Users, the Ops Cockpit and Network Topology; auditor, with `compliance_reader`, for the unified audit trail. Remote support also checks that the device, the session and the recording belong to the caller's organization, because the device and the recording store know sessions by id alone. `internal/access/role_tier_gate_testdb_test.go` drives each tier through the real route table |
| Elevation | An organization's admin names another organization's service or identities in a service policy (`#all`, `#<its service>`, `@<its id>`), gives one of their identities an attribute another organization's or the install's policy grants (`access-proxy-clients`, `browzer-users`, an `org-`/`app-` marker, a group attribute), or gives a new service another organization's intercept address, dial roles or attributes, and so dials, hosts or captures another organization's services and traffic | For anyone but an install administrator, service roles resolve only to the organization's services and identity roles to its identities or the install's; attributes OpenIDX manages cannot be set or removed, nor one a policy the organization does not own grants; Add Service refuses another's intercept address and roles (`internal/access/ziti_roles.go`). `internal/access/ziti_role_scope_testdb_test.go`. **Residual:** the checks hold at write time. Group attributes from user sync are bare group names unless `ZITI_PER_ORG_ATTRIBUTES` (default off) is on, so a policy on a group attribute can reach same-named groups of other organizations -- to the policy organization's own services only. The reconciler's route Dial policies grant `#browzer-users`/`#access-proxy-clients`, held across organizations, whatever that setting says; only a published route, or `ACCESS_ASSIGNMENT_ENFORCE` for application-backed routes, replaces the grant, so a route's own sign-in is the control that keeps other organizations out of its service |
| Spoofing / tampering | A signed-in user records device posture for someone else's Ziti identity through the self-report (`POST /api/v1/access/ziti/posture/device`), failing that identity's posture checks or passing them | The self-report takes only one of the calling user's own identities in their organization, by its id or its controller id, and answers `404` for any other, recording nothing (`callersOwnZitiIdentity`, `internal/access/ziti_fabric_handlers.go`). `internal/access/ziti_posture_self_report_testdb_test.go` |
| Tampering | A request value rewrites the OpenZiti controller query it is put into: the session list's `type`, an id in a management path, a service or config name in a lookup filter | The session type is one of the controller's two types, `Dial` or `Bind`, or the request is refused with `400`; ids are path-escaped, and names are quoted as strings of the controller's query language and query-escaped (`zitiFilterEquals`, `internal/access/ziti.go`). `internal/access/ziti_controller_query_testdb_test.go` |
| Elevation | A signed-in user who is not an administrator adds an outbound SCIM target at a server of their own, or syncs one, and has the organization's users and groups sent there; or rewrites the provisioning rules that shape them | Every `/api/v1/provisioning` route -- rules, targets, their connection test, sync and status -- needs `admin` or `super_admin`, with OPA on or off (`requireAdminRole`, `internal/provisioning/service.go`); the inbound SCIM server's user and group routes answer a machine credential or an administrator, and refuse a signed-in person's own token (`requireSCIMProvisioner`, `internal/provisioning/scim_provisioner_gate_test.go`). `internal/provisioning/admin_gate_testdb_test.go` drives all thirteen routes through the real route table |
| Repudiation | "The platform granted that on its own" | Route/policy changes are admin actions in the audit chain |

### 4.5 PAM broker path (guacd, wasm-ssh, SSH CA)

| Threat | Vector | Mitigation |
|---|---|---|
| Info disclosure | Privileged password shown to the user | Broker-side injection: the vault reveal happens server-side at connection setup (`internal/access/pam_entries.go`); for SSH, short-lived certificates (10 min default, 60 min hard cap) signed by a CA whose private key never leaves the vault (`internal/access/ssh_ca.go`) |
| Elevation | Checkout without justification or beyond window | Checkouts carry reason + expiry; a leader-gated sweeper expires overdue checkouts every 60 s cluster-wide (`internal/vault/sweeper.go`); break-glass is a distinct, loudly-audited path (`internal/access/pam_checkout_control.go`) |
| Repudiation | Privileged user denies actions on a target | Full session recording (§4.7) + audit chain; recordings support retention and legal hold |
| Tampering | Disable recording mid-session | Recording is broker-enforced, not client-optional |
| Info disclosure | An SSH session to an entry on the overlay leaves the overlay, or the access service's identity reaches more than it needs | The browser terminal and the command gate dial the entry's OpenZiti service from the access service (`internal/access/pam_overlay_dial.go`) and never the entry's host, so with the overlay down the launch is refused. The `access-proxy` identity is named on the Dial policy of SSH entries on the overlay only; enabling adds it, the reconciler converges it, and removing the entry removes the policy. A proxied route or an MCP server that names an entry's service is refused (`ZitiTransport`), so that identity's grant is not a way around the entry's own gates. `internal/access/pam_overlay_dial_testdb_test.go`, `internal/access/pam_overlay_grant_test.go`, `internal/access/pam_overlay_service_test.go` |
| Info disclosure | guacd speaks cleartext protocols inside its segment | **Operator obligation R3**: guacd must be network-isolated with the access service as its only client (see §5 and SECURITY-HARDENING.md) |
| Info disclosure | A route's Guacamole feature password read from the database, a backup or the feature API | Sealed with the access service's `ENCRYPTION_KEY` cipher before it is stored, and never returned: the feature reads carry `guacamole_password_set` in its place (`storedConfigJSON`, `redactFeatureConfig`, `internal/access/feature_manager.go`). An enable that leaves it out reuses it only for the same protocol, host, port and user. Values stored in plaintext by earlier releases are sealed when the access service starts (`SealStoredSecrets`). The vault-backed injection above keeps the password out of the access service altogether |

### 4.6 Credential vault (`internal/vault`)

| Threat | Vector | Mitigation |
|---|---|---|
| Info disclosure | Database leak of `vault_secrets` | Envelope encryption: per-version key = HKDF-SHA256(KEK, `secretID:version`), AES-256-GCM; the derivation context binds each blob to its secret and version, so ciphertext cannot be replayed under another secret (`internal/vault/crypto.go`) |
| Info disclosure | KEK sitting in container env | Optional **OpenBao KEK source**: keys fetched once at boot over verified TLS with a scoped token, **fail-closed** — any error aborts startup rather than silently falling back to env (`internal/vault/openbao.go`); without OpenBao this is residual R1 |
| Elevation | Valid-but-stale session reveals a high-value secret | Per-secret `require_step_up`: reveal refuses with 403 + `X-Step-Up-Required` unless a step-up MFA was completed within a short window (≤ 15 min, pinned by `internal/vault/stepup_test.go`; migration v115) |
| Tampering | Key-rotation gaps | Keyring model: new seals use the active KEK id, old versions decrypt under their recorded id until the operator retires that key — rotation without mass re-encryption |
| Repudiation | Untraceable secret use | Every reveal records who, which secret, and the stated reason (JIT checkout, PAM connect, break-glass) |

### 4.7 Session recordings (`internal/access/recording_crypto.go`)

Explicit in-code threat model: a filesystem-level compromise (backup leak,
stolen disk, mistakenly public path) yields only ciphertext. Each recorder
chunk is AES-256-GCM encrypted under a per-session HKDF-SHA256 key from a
32-byte master keyring; frames carry the key id (rotation-safe), a fresh
random 12-byte nonce (never counter-derived), and a length prefix so a
crash-truncated tail is detected instead of corrupting the recording. The
master key lives in the service's secret config, never on the recording
disk. S3 backend inherits the same framing.

### 4.8 Audit pipeline (`internal/audit`)

| Threat | Vector | Mitigation |
|---|---|---|
| Tampering | Admin edits or deletes audit rows to hide abuse | **HMAC-SHA256 chain linking**: each event carries the previous event's hash; verification walks the chain and flags any break (`internal/audit/logger.go`, `IsTampered`, `VerifyChain`). `unified_audit_events`, which holds device, proxy and overlay events, has its own chain with the same sealer and key. The end of each chain is checked against a signed head that can only move forward (`audit_chain_heads`), which the SIEM forwarder also sends out. Residual: full write access to the database with no copy outside it (`docs/docs/reference/audit.md`) |
| Repudiation | Disputed admin action | Unified events capture actor, org, action, and context; compliance reports and streaming (WebSocket) are read paths over the same store |
| Tampering (injection) | CRLF sequences in attacker-controlled fields forging log lines | Param-derived log fields are scrubbed of `\n`/`\r` before logging (`scrubLogValue` pattern, mirrored across services; CodeQL `go/log-injection` runs in CI as a gate) |
| Spoofing | Anyone who can reach an edge posts a forged event (actor, IP, action, outcome of their choosing) into any organization's trail through `POST /api/v1/audit/events`; the sealer chains it, so verification passes | The ingestion route takes only `INTERNAL_SERVICE_TOKEN` in `X-Internal-Token`, compared in constant time; a user's access token is refused like no credential (`internal/audit/ingest_auth.go`). Every shipped edge refuses the route while passing the console's `GET` of the same path: APISIX (a POST-only deny route), the lite install's nginx (`limit_except GET`), the gateway service, and the Helm Ingress, which routes the audit prefix to the audit service's edge listener that serves no ingestion (`AUDIT_EDGE_ADDR`). `scripts/check-audit-ingest-edges.sh` keeps every edge that way in CI |
| Elevation | A signed-in user who is not an administrator registers, lists, tests or deletes the organization's audit-event webhook subscriptions | `/api/v1/audit/webhooks` needs `admin` or `super_admin` (`requireWebhookAdmin`, `internal/audit/stream.go`); `internal/audit/webhook_admin_gate_testdb_test.go` drives each route through the routes as `cmd/audit-service` mounts them |
| DoS | Audit backend down ⇒ silent audit loss | Health/readiness endpoints per service; operational control §5.2 requires verifying a test admin action lands in `unified_audit_events` |

### 4.9 Clients (endpoint agent, companion app, Android agent)

Enrollment is QR + OAuth; Android adds **Play Integrity** verification
(`internal/access/play_integrity.go`) and posture checks feed policy. Remote
support (WebRTC) runs in the staff member's browser. Recording a staff session
is optional and that browser uploads it, so it is no evidence against that
person; a vendor's session is recorded by the broker. Recordings use §4.7's
crypto, with retention and legal hold. TURN credentials are minted short-lived
(`internal/access/turn_credentials.go`). A stolen device holds its own Ziti
identity, which carries its user's groups and application attributes while the
agent is active, so it reaches what that user may reach until the device is
revoked or the kill switch severs it.
An administrator's revoke of an agent stands: the agent's credential is
refused on every agent route, and an enrolment that names the revoked
agent's device fingerprint, by enrollment token or by OAuth, is refused too
(403 `agent_revoked`) rather than re-activating the agent with a new token
(`internal/access/agent_reenrol_revoked_testdb_test.go`). The fingerprint is
the client's claim, so the enrollment credential, not the revoke, is what
keeps a machine from enrolling again as a new agent.

The Go agent also has a device key, in the TPM or the software key store on
Windows and in a file its account alone can read elsewhere
(`agent/internal/devicekey`). While the server holds the public half, a copy of
the agent's token is not enough to report posture, answer a fleet command or
send diagnostics as the device: each needs a signature by the key over the
method, path, query and body. The other agent routes (configuration, claiming a
device, remote-support consent and signalling, Windows app discovery) need it
from the first one the server verifies there, so agents that sign only their
reports keep working; the token alone cannot undo that, only a report signed
with the key or a new enrollment
(`internal/access/agent_request_signature.go`). A signature is accepted for
five minutes either side of the server's clock and once: used ones are rows in
PostgreSQL that every replica reads, and a request whose signature cannot be
recorded is refused. Redis has no part in it, so losing Redis neither stops the
fleet nor lets a request be replayed
(`internal/access/agent_signed_requests_testdb_test.go`). On Windows the service
signs for the tray and the desktop app, and only the requests those make. An
agent without a key, the Android agent among them, is known by its token alone.

#### The companion app (`client/`, Flutter)

The app is a shell over the same Go engine as the agent: in the app's own
process on Android and iOS (`agent/mobile`, gomobile), and through a local
`openidx-agent serve` process on a desktop.

| Threat | Vector | Mitigation |
|---|---|---|
| Info disclosure | The stored session or the agent's credential read out of a phone's files or a backup | The engine seals both with a key held in the Android Keystore or the iOS Keychain, and does not start on a phone without one (`agent/mobile/keystore.go`, `resealExisting` in `agent/mobile/mobile.go`). Android backup and device-to-device transfer are off, and on iOS the engine's directory is excluded from backup (`scripts/check-mobile-secrets-at-rest.sh`). The app's own secrets, authenticator seeds among them, are held through the platform keystore or keychain (`client/lib/state/api_providers.dart`) |
| Spoofing | Another app receives the sign-in redirect, whose `openidx://` scheme any app can register | Authorization code with PKCE (S256): the code is exchanged only with the verifier the engine kept, and only for the `state` it issued (`StartMobileLogin`, `MobileLogin.Exchange`, `agent/internal/sso/sso.go`). A session on a device enrolled to the person signing in is bound to it, so revoking the device ends the session |
| Spoofing, elevation | Another account on a desktop talks to the engine's local control API, or answers in its place | macOS and Linux: a Unix socket in a directory of the user's own, which hands out only connections from the user the engine runs as. Windows: a loopback port that requires a random bearer token, written to a file only that user, SYSTEM and Administrators can open (`agent/internal/control`) |
| Elevation | Someone holding an unlocked phone opens the app | An app lock with the device's biometrics or credential, which the person can turn on; its strict setting keeps the app locked when the device cannot authenticate (`client/lib/mobile/app_lock.dart`) |

The app's posture summary comes from the engine's checks: a check with no
implementation for the platform is marked unsupported, and compliance is then
not claimed (`ComplianceOf`, `agent/internal/agent/posture.go`).

#### The agent's update chain

An update is an installer the agent runs with administrator rights, so what
the feed says is not believed on its own. This is about self-update
(`agent/internal/updater`); the Windows service checks about every six hours,
and elsewhere an update is installed by `openidx-agent update --apply` or a fleet command.

| Threat | Vector | Mitigation |
|---|---|---|
| Spoofing, tampering | Whoever serves or rewrites the update feed names their own installer and its digest | The manifest is signed, over its version, URL, digest and expiry, and verified against a publisher certificate built into the agent before anything is downloaded; a manifest without a valid signature installs nothing (`agent/internal/updater/trust.go`). An operator who publishes their own builds replaces that certificate with `update_trusted_cert` in `agent.json`, which the Windows service obeys only when no account but SYSTEM and administrators could have written the file; on Linux and macOS a process obeys it only when no account but root and its own could have, and the certificate otherwise comes from the root-owned `/etc/openidx-agent/update-publisher.pem` (`agent/internal/agent/update_trust.go`) |
| Tampering | The installer changed in transit or on disk | The manifest and artifact URLs must be `https` (`http` to loopback only); the download is checked against the signed SHA-256, kept under a random name in a directory other accounts cannot write, and checked again before it is applied (`agent/internal/updater/updater.go`) |
| Tampering | An old, correctly signed manifest served to hold devices on an old version, or to move them back | A manifest past its expiry is refused, and without a pin a device only moves forward. A version the server names for the device installs from that version's own manifest whatever its age, and moves a device back only when the server allows it (`agent/internal/updater/rings.go`) |
| Elevation | A server, or an administrator of one, directs devices to another feed | The server chooses the feed, the version and a pause; which publisher a device trusts is not something it sends |
| Info disclosure | The release signing key reaches a build that is not a release | In CI only release builds and the monthly re-signing of the release channel's manifest read it, in the `release-signing` environment (`.github/workflows/windows-client-build.yml`, `.github/workflows/agent-channel-refresh.yml`). A server that mirrors the channel signs each answer itself with `AGENT_MANIFEST_SIGNING_KEY` (`internal/access/agent_mirror.go`), so that server and its key are part of this chain |

### 4.10 Supply chain and SDLC

| Threat | Vector | Mitigation |
|---|---|---|
| Tampering | Vulnerable or malicious dependency | `govulncheck` (symbol-level, **blocking**), Trivy, Dependabot/Renovate; `security-scan.yml`'s aggregate gate no longer carries `continue-on-error` |
| Tampering | Injected code defect | CodeQL (blocking), Semgrep, merge-blocking Required Checks (build, full tests, integration, orgscope) |
| Info disclosure | Committed secrets | Gitleaks in CI (non-blocking for license reasons — documented); `.env.production` templates use `:?` required-var syntax so compose refuses to start with unset secrets |
| Tampering | Image substitution | Images built in CI with provenance/SBOM attestation; the release checksums and the Helm chart are signed with keyless cosign; the images are not signed yet ([#960](https://github.com/mhmtgngr/openidx/issues/960)) |
| Spoofing | A shipped default names a domain, or a registry or GitHub namespace, the project does not own, so whoever registers it receives what installs send there: the Helm chart's issuer and ingress hosts, the console's support address and WebAuthn fields, Alertmanager's addresses, the welcome mail's link, the SCIM documentation link and the Terraform modules' chart source all did, up to v1.38.0 | No default names one. The chart has no issuer default and requires `config.oauthIssuer`, and refuses any value naming a host under the project's name at .io, .org, .com, .net or .dev (`openidx.rejectPlaceholders`, `deployments/kubernetes/helm/openidx/templates/_helpers.tpl`); `scripts/check-unowned-domains.sh` fails CI when one comes back anywhere in the tree; migration v210 cleared the stored copies of the settings defaults |

### 4.11 Requests to URLs an organization supplies (`internal/common/netutil/outbound.go`)

| Threat | Vector | Mitigation |
|---|---|---|
| Info disclosure (SSRF) | An organization's administrator points a webhook, an audit-stream webhook, an outbound SCIM target, an SSF stream's delivery endpoint or a SAML metadata URL at an address inside the platform's network -- the cloud metadata endpoint, another service's port -- and reads the answer back: the first 1000 bytes of each webhook delivery, the SCIM connection test's error, the parsed metadata | The **outbound guard** resolves the host when the URL is saved and refuses it (400) if it names or resolves to a loopback, private, link-local, shared (`100.64.0.0/10`), unspecified, multicast or reserved address, in any spelling (IPv4-mapped, NAT64, 6to4, IPv4-compatible). Every connection is checked again and dialed only at the address that was checked, so a name that moves inward after it was saved (DNS rebinding) is refused, and a URL saved before the guard existed gets nowhere either. Redirects are not followed (the SAML metadata fetch follows them, each hop checked at its connection); behind an HTTP(S) proxy the destination is checked before the proxy is handed it. The refusal names the host and the kind of address, never where a name resolved. `OIDX_OUTBOUND_ALLOWLIST`, empty by default, is the operator's list of internal receivers allowed anyway. `internal/common/netutil/outbound_test.go`, `internal/webhooks/outbound_guard_testdb_test.go`, `internal/admin/webhook_destination_testdb_test.go` |
| Info disclosure (SSRF) | A publish target (a proxy route's `to_url`, a published application's target or its OpenAPI, sitemap or crawl URL, the connection test and the health check) names the platform's own address: loopback, the platform's database, cache, controller, routers or the host it runs on, in any spelling | The **publish guard** judges every address field when it is saved (400 `target_refused`) and every connection the access service makes to it, on every port, dialling only the address it checked, so a name that moves inward after it was stored is refused too. Redirects are not followed. What another component connects (a router's `host.v1`, the BrowZer hop, APISIX upstream nodes, a Guacamole connection) is written as a checked IP address; for a route it is the address judged at save (`proxy_routes.target_pin`). The refused addresses are loopback, link-local, reserved and multicast ranges, the platform's own addresses (the services the access service dials, and the hosts in `PUBLISH_PLATFORM_HOSTS`, by name and address), IPv6 addresses with a zone id and `NETWORK_TARGET_DENY_CIDRS`; private addresses stay allowed, since publishing to a private network is the purpose. The refusal names the host, never where a name resolved. Residual: routes saved before migration 273, pool members and Guacamole hosts have no stored address and follow DNS between writes, only to addresses that pass; generated BrowZer and APISIX files already written stay until they are next generated; while a name cannot be looked up, a router keeps the host config it had (which may hold a name, if an earlier release wrote it) for up to 15 minutes, and a hop keeps the address last checked; an HTTP redirect answered by an application at the edge or the hop is followed by the browser, not judged; PAM targets, MCP upstreams and `from_url` are not judged; a service of the install that is not on the list is an ordinary private address, and in Kubernetes a pod's own IP is not covered by its Service name; a `PUBLISH_PLATFORM_HOSTS` name whose lookup has never succeeded is, after the first 30 seconds, refused by name only; a changed address of a listed name whose lookup is failing is not known until one succeeds. `internal/access/publish_target_guard.go`, `internal/access/publish_declared_hosts.go`, `internal/access/publish_declared_hosts_test.go`, `internal/access/publish_zone_test.go`, `internal/access/publish_target_pin.go`, `internal/access/publish_target_guard_test.go`, `internal/access/publish_target_testdb_test.go`, `internal/access/publish_save_testdb_test.go`, `internal/access/publish_emit_test.go`, `internal/access/publish_rejudge_testdb_test.go` |
| Info disclosure (SSRF) | The same, through a URL not yet behind the guard: an external identity provider's token and userinfo endpoints on the legacy (pre-discovery) sign-in path, an OIDC back-channel logout URI, a SAML service provider's single-logout URL, EDR connector and BambooHR base URLs | Residual R9 (section 5) |

### 4.11 Admin console (browser)

The console keeps its access token in memory and never sees its refresh token,
which the oauth service holds in an `HttpOnly` cookie
(`internal/oauth/console_token.go`). Script that runs in its origin can still
act as the signed-in person while the page is open (residual R9).

| Threat | Vector | Mitigation |
|---|---|---|
| Elevation, info disclosure | One administrator writes HTML that another administrator's console renders, such as an email template opened in the preview, and its script reads that administrator's tokens | HTML the console did not write is shown only in an `<iframe srcdoc>` whose `sandbox` grants nothing, so it runs no script and has an opaque origin (`web/admin-console/src/components/email-preview-frame.tsx`). The console's lint configuration refuses `dangerouslySetInnerHTML`, `innerHTML` and the other markup sinks, and a `srcdoc` frame without `sandbox` |
| Elevation, info disclosure | Script injected into the console by any other route | Every nginx configuration that serves the console sends a Content-Security-Policy from each location that answers with its files: no inline script and no `eval` (`script-src 'self'`, plus the Turnstile origin on the login page), `object-src 'none'`, `base-uri` and `form-action` held to the console's origin, and `frame-ancestors 'none'` (`'self'` in the two site configurations). `scripts/check-console-csp.sh` fails CI when a location loses or loosens it, and the build fails if it would emit an inline script the policy refuses |
| Spoofing | A page elsewhere has the browser send the refresh cookie and renews the person's access token, or spends it | The cookie is `SameSite=Strict` and, over TLS, `__Host-`; `/oauth/console/token` refuses a request that does not come from the console's own origin, a sibling host's included, and no wildcard origin may send credentials (`internal/oauth/console_token_testdb_test.go`, `internal/common/middleware/oauth_cors_test.go`) |
| Info disclosure | Script gets a code issued to the console and takes a refresh token at the public token endpoint, where it would be in the body | `/oauth/token` issues the console no refresh token, whatever scope is asked for |
| Tampering | Clickjacking | `frame-ancestors` in the policy, and `X-Frame-Options` |

#### SSH command rules: a guard-rail, not a sandbox

An organization can block, alert on or require approval for commands in
brokered SSH sessions (`internal/access/sshgate`), before they reach the
target: in the browser terminal directly, and for Guacamole through the access
service's SSH listener, which takes a one-time login per session and keeps the
vault credential from guacd. Where a launch of an entry with rules cannot go
that way, it is refused.

The rules judge the **text of a command line**, not what the target then does
with it. Someone set on getting round them can. They do not see:

- what a script or program already on the target does (`./cleanup.sh`);
- shell escapes from editors, pagers and other full-screen programs, and what
  is typed inside them or inside `tmux` and `screen` (block those programs by
  rule if that matters);
- aliases, functions, and names built from variables or file-name patterns;
- what the shell's own key bindings run beyond the usual ones, and the editor
  its vi mode opens on a line;
- encoded or assembled commands (`echo ... | base64 -d | sh`);
- commands typed into an interpreter (`python`, a database shell) or piped to
  a command's input;
- what is typed at a password prompt, which is neither judged nor stored;
- the other ways to the target: a session not brokered by the access service,
  a revealed or checked-out credential (an SSH certificate is refused for an
  entry whose rules bind the caller);
- sessions that were already open, without rules, when a rule was added.

**Operator obligation:** treat the rules as a way to stop mistakes and to be
told about risky work, and give the account on the target only the rights it
needs (a least-privilege account, a `sudo` policy, a restricted shell). That
is what limits a person who means harm. An allow-list narrows what a line can
start with; it does not change this.

## 5. Residual risks and operator obligations

Honesty section — what the platform does **not** absorb for you:

| # | Residual risk | Operator action |
|---|---|---|
| R1 | Vault/recording KEKs in env vars where OpenBao isn't configured | Configure the OpenBao KEK source, or protect env via your orchestrator's secret store; rotate KEKs on the keyring schedule |
| R2 | Access tokens outlive revocation by up to 1 h (markers bite at refresh) | Use the kill switch during incidents; keep the 1 h TTL (don't extend it) |
| R3 | guacd handles decrypted RDP/VNC/SSH inside its segment | Network-isolate guacd; only the access service may reach it; never expose it publicly |
| R4 | `ACCESS_ASSIGNMENT_ENFORCE` is on for a fresh install, but an install from before [#956](https://github.com/mhmtgngr/openidx/issues/956) keeps its own value, which defaults off | Run the rollout (assignment report → assign → enforce) — `docs/plans/2026-08-30-access-and-login-convergence.md` |
| R5 | Redis compromise exposes session/challenge state and could suppress revocation markers | Run Redis with auth + TLS, private network only; watch the revocation-warning path |
| R6 | RLS is the tenant wall; a DB superuser or a `BYPASSRLS` role is not subject to it. In production a service refuses to start on such a role, and requires `DATABASE_BYPASS_URL`, with which migration 231 stops the policies from honouring `app.bypass_rls` ([#964](https://github.com/mhmtgngr/openidx/issues/964)). The bypass role's own credential still reads every tenant | Restrict superuser access, protect the bypass credential, encrypt DB storage and backups, alert on policy changes |
| R7 | On a single box, the local DB dumps are not encrypted and live on the same VM as the database. The off-box copy is encrypted with age, but only once an operator configures a target and recipients (`deployments/scripts/pg-backup.sh`); the Helm backup CronJob encrypts with `BACKUP_ENCRYPTION_KEY` | Configure the off-box copy, keep the age identity off the box, and use storage that the box cannot delete from; encrypt the local disk; drill restores (`pg-restore-verify.sh --from-offbox`, `make dr-game-day`) |
| R8 | JWT signing key age is not tracked in code | Rotate ≤ 90 days per operational control §5.2 |
| R9 | Some requests to administrator-configured URLs are not behind the outbound guard (§4.11): external identity providers, OIDC back-channel logout, SAML single logout, EDR connectors, BambooHR. Most are blind (the answer is not shown), and internal identity providers and service providers are common | Restrict the services' egress to what they need; treat those settings as an administrator's trust |
| R9 | Script that runs in the admin console's origin can use its access token, and get new ones, while the page is open. It cannot take the refresh token away. The Content-Security-Policy that stops injected script works only where it is sent (§4.11) | Serve the console with the nginx configurations this repository ships. If another web server or a CDN serves the built console, send the policy from `deployments/docker/nginx/admin-console.conf` on its documents and files, and keep it off the API, OAuth, SAML and Guacamole paths |

Assumptions: TLS everywhere at TB1 (enforced for DB by
`ValidateProduction()`); operator keeps host OS and container runtime
patched; time is roughly synchronized (TOTP, token expiry).

## 6. Keeping this model true

Re-check this document whenever: a new service or listener appears; a new
secret class is stored; an enforcement point is added or a flag default
flips (especially R4); or a §5 residual is engineered away. The recurring
verification lives in the controls under
[`docs/evidence/`](https://github.com/mhmtgngr/openidx/tree/main/docs/evidence)
— this file explains *why* those controls exist; those files say *when to
run them*; the [control mapping](./COMPLIANCE-CONTROL-MAPPING.md) says
*which audit criteria they satisfy*.
