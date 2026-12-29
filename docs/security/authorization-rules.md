# Authorization rules (OWASP ASVS 5.0, V8.1)

For operators and reviewers of a level 2 review. It describes the code in this
repository. Route-level tests are the detailed reference.
Short file names in the tables are in the directory named earlier in the same
table or under `internal/common/middleware`.

## Credentials accepted by the APIs

| Credential | Rule | Source |
|---|---|---|
| User access token | RS256, checked against JWKS. ID tokens, tokens without API access and revoked tokens are refused. | `internal/common/middleware/middleware.go` |
| Organization binding | A token acts only in the organization it was issued in, except for a platform administrator. | `internal/common/middleware/tokenorg.go` |
| API key or personal access token (`oidx_`) | Accepted by admin-api, access-service and oauth-service middleware. Stored as a SHA-256 hash, with status, expiry and organization. | `cmd/*/main.go`, `internal/apikeys/service.go` |
| Internal service token (`X-Internal-Token`) | Service-to-service calls such as policy evaluation and audit event ingest. An empty configured token matches nothing. | `internal/common/middleware/internal_token.go`, `internal/audit/service.go` |
| Enrolled device agent | Agent ID and agent token, compared with a stored hash. Revoked and retired agents are refused. | `internal/access/agent_auth.go` |

## Role tiers

Order: `super_admin` > `admin` > `operator` > `auditor` > `user`.
`compliance_reader` is a separate role for reading the audit trail
(`internal/auth/roles.go`). Organizations can create more roles. The name
`super_admin` is reserved for the default organization
(`internal/identity/service.go`).

## Who may do what, by service

"Admin" means `admin` or `super_admin`.

| Service and resource group | Who | Source |
|---|---|---|
| identity: own profile, password, tokens, consents, privacy, sessions, factors, trusted browsers | Any signed-in user, for their own records | `internal/identity/service.go` (`isIdentitySelfService`), `authz_surface_test.go` |
| identity: all other authenticated routes (users, roles, groups, providers, policies, bypass codes) | Admin. This is the default for a new route. | `internal/identity/service.go` |
| identity: invitations, email verification, password reset, login bootstrap | No sign-in. The list and reasons are in the test. | `internal/identity/authz_surface_test.go` |
| identity: ending another user's session | Admin or `operator` | `internal/identity/service.go` |
| admin-api: application catalog list | Any signed-in user | `internal/admin/service.go` (`RegisterRoutes`) |
| admin-api: applications, directories, service accounts, API keys, webhooks, analytics, sessions, alerts | Admin | `internal/admin/service.go`, `route_gating_test.go` |
| admin-api: vault, credential rotation, PAM overview | Admin | `cmd/admin-api/main.go` |
| admin-api: own notifications and notification preferences | Signed-in user, for their own records | `internal/notifications/service.go` |
| admin-api: install-wide settings (for example SMS delivery, signing key rotation, the shared IP list) | Install administrator (defined below) | `internal/admin/service.go` |
| admin-api: organizations | Create: platform administrator. Change and manage members: also the organization's owner or admin. Read: also its members | `internal/organization/service.go` |
| governance: own access requests, approvals, assigned reviews | Signed-in user; the handler decides per record | `internal/governance/service.go` |
| governance: writes to policies, campaigns, reviews | Admin (when OPA is not enforcing) | `internal/governance/service.go` (`requireAdminWithoutOPA`) |
| governance: reads of policies, campaigns, findings, entitlements | Admin, `operator`, `auditor` (when OPA is not enforcing) | same file (`requireProgramReaderWithoutOPA`) |
| provisioning: `/api/v1/provisioning` | Admin | `internal/provisioning/service.go` |
| provisioning: SCIM users and groups | Client-credentials token of an application with API access, or admin | `internal/provisioning/service.go` (`requireSCIMProvisioner`) |
| audit: read, search, stream, export, reports | `auditor`, `compliance_reader`, `operator`, admin | `internal/audit/reader_gate.go` |
| audit: webhooks | Admin | `internal/audit/stream.go` |
| access: routes, proxy sessions, network resources, PAM administration | Admin | `internal/access/service.go` |
| access: operator pages (network, devices, support) | `operator` and above | `internal/access/role_tiers.go` |
| access: unified audit views | `auditor`, `compliance_reader` and above | `internal/access/role_tiers.go` |
| access: `/my/...` and own sessions and requests | Signed-in user; the handler decides per record | `internal/access/service.go` |
| oauth: clients, SAML service providers, SSF management | Admin | `internal/oauth/service.go`, `saml.go` |

Object-level checks are done in the handlers and queries, for example
`WHERE user_id = <caller>`. The identity test names the check for each
self-service route that takes an ID (`ownershipChecks`).

## Platform administrator and tenant administrator

| Kind | Definition | May | Source |
|---|---|---|---|
| Tenant administrator | Admin role in an organization | Administer that organization | `tokenorg.go` |
| Install administrator | Admin role held in the default organization, by a user who belongs to it | Also change install-wide settings (for example SMS delivery) | `internal/common/middleware/platform_admin.go` |
| Platform administrator | `super_admin` held in the default organization | Also act in another organization | `tokenorg.go` |

## API key scopes

| Rule | Source |
|---|---|
| A scope has the form `read:<resource>` or `write:<resource>`. The resource is the first path segment after `/api/v1`; the audit log, audit retention, audit archive and login history paths use `audit`. | `internal/common/middleware/api_key_scope.go` |
| `GET` and `HEAD` need `read`; other methods need `write`. `write` does not include `read`. | same |
| A key with no scopes is not limited by scopes. The legacy value `service_account` does not limit. | same |
| Scopes only limit. Role checks still apply. A user's key carries no roles; a service account's key carries the role `service_account`. | `internal/common/middleware/middleware.go` |

## Tenancy and row-level security

| Rule | Source |
|---|---|
| Tenant tables have `org_id` and forced PostgreSQL row-level security. | `internal/migrations`, `docs/SECURITY-TENANCY.md` |
| Services connect as `openidx_app`. In production they stop if the role is a superuser or has `BYPASSRLS`. | `internal/common/database/bypass.go`, `deployments/docker/docker-compose.yml` |
| The organization is resolved per request and set on the database connection or transaction (`RLS_MODE`, default `session`). | `tenant_resolver.go`, `internal/common/database/rls.go` |
| Some lookups that run before a tenant is known bypass row security, for example API key and agent token lookup. | `internal/apikeys/service.go`, `internal/access/agent_auth.go` |

## OPA

| Item | Behavior | Source |
|---|---|---|
| Switch | `ENABLE_OPA_AUTHZ`, default `false`. `OPA_AUTHZ_MODE` is `enforce` (default) or `observe`. A fresh Compose or Helm install sets `true` and `observe`. | `internal/common/config/config.go` |
| Scope | admin-api, governance, provisioning | `cmd/*/main.go` |
| Input | Caller's roles, groups and permissions delegated in the request's organization, method, route template | `internal/common/middleware/opa.go` |
| Decision | Allow and no deny. When enforcing in production, an unreachable OPA means refusal. | same |
| Policy | Role table, open signed-in routes, routes a delegated permission opens, separation-of-duties denies | `deployments/docker/opa/policies/authz.rego` |

## Fresh second factor (`STEPUP_GATE`)

| Item | Behavior | Source |
|---|---|---|
| Values | `off` (code default), `observe`, `enforce`. The production Compose file sets `enforce` by default. | `internal/stepup`, `deployments/docker/docker-compose.prod.yml` |
| Applies to | Writes by callers with an admin role in admin-api, identity, governance, provisioning, oauth management and access admin routes; PAM launch and reveal | `internal/common/middleware/stepup.go`, `internal/governance/stepup.go`, `internal/access/stepup_gate.go` |
| Not applied to | Reads, machine credentials, callers without an admin role, and the governance writes listed in `noStepUp` | same |
| Window | `STEPUP_MAX_AGE`, default 15 minutes; the console setting overrides it. Refreshing a token does not renew it. | `internal/stepup` |
| Vault | A secret marked `require_step_up` needs a step-up completed in the last 5 minutes to reveal, for administrators too. This does not depend on `STEPUP_GATE`. | `internal/vault/store.go` |

## Agent and service credentials

| Credential | Authorization | Source |
|---|---|---|
| Service account key | Role `service_account` plus key scopes. Not an admin. | `middleware.go` |
| Client-credentials token | No user. Used by the SCIM server. | `internal/provisioning/service.go` |
| Token exchange (RFC 8693) | Delegation is recorded in the `act` claim. | `internal/oauth/token_exchange.go` |
| MCP gateway call | Access token, same organization, per-tool allowlist by client or role; some calls wait for human approval. | `internal/access/mcp_gateway.go` |
| Route service token | An API key of a service account that a route admits. | `internal/access/route_service_tokens.go` |
| AI agent credential | Issued and stored as a hash by admin-api. | `internal/admin/ai_agents.go` |

## Contextual and environmental attributes (8.1.3, 8.1.4)

| Attribute | Used for | Source |
|---|---|---|
| Time since last second factor | Step-up gate | `internal/stepup` |
| Enrolled factors, trusted browser, client location and risk | Whether sign-in needs a second factor | `internal/oauth/mfa_policy.go`, `internal/risk` |
| Blocked or listed IP, user-agent change, device trust, posture score | Proxy access risk score or refusal | `internal/access/context_evaluator.go` |
| Country, device trust, maximum risk score, inline policy (per route) | Proxy access decision | same |

Related switches, off by default: `ABAC_ENFORCE`, `ACCESS_ASSIGNMENT_ENFORCE`,
`POSTURE_DEVICE_TRUST_GATE`, `PAM_SESSION_RISK_GATE` (`config.go`).

## Field-level rules

### A person's own account

| Field or action | Self | Rule | Source |
|---|---|---|---|
| ID, username, creation date | Read | Not changed by `PUT /users/me` | `internal/identity/service.go` |
| First name, last name | Read and change | | same |
| Email | Read and change | Needs proof (current password). Marked unverified until confirmed. | same, `factor_proof.go` |
| `enabled` | Read; may set to false | Only an administrator can enable an account. | same |
| `emailVerified`, MFA status | Read | | same |
| Roles and groups | No change through self-service | Role and group routes need admin. | `authz_surface_test.go` |
| Password | Change | Needs the current password. Minimum length (12 by default, set in the console, never below 8), common-password list, check against the username, address and product name, optional breach check (`PASSWORD_BREACH_CHECK`). No character-class rule. | `internal/identity/password_rules.go`, `password_change.go` |
| Second factors | Manage own | Removing or replacing needs proof from the account holder. | `internal/identity/factor_proof.go` |

Administrators change other accounts through `/users/:id` and related routes,
including name, username, email, enabled state, roles, groups, password reset
and factor reset (`internal/identity/service.go`, `user_repository.go`).

### Secrets and what the API returns

| Secret | Returned | Source |
|---|---|---|
| Password hash | Never | `internal/identity/models.go` |
| TOTP secret, backup code hashes, hardware token key, push device token | Not in record JSON (`json:"-"`). Enrollment gives the user what the authenticator needs. | `internal/identity` |
| API key and personal access token | Once, at creation; lists show a prefix | `internal/apikeys/service.go`, `handlers_selfservice.go` |
| OAuth client secret | At creation and regeneration; blank on read and absent from the list | `internal/oauth/service.go`, `oauth_client_store.go` |
| Identity provider client secret | Never (`json:"-"`) | `internal/identity/identity_provider.go` |
| Webhook signing secret | Not in the subscription JSON | `internal/webhooks/service.go` |
| Directory and SMS credentials | Redacted or masked on read | `internal/directory/secrets.go`, `internal/sms/config_bridge.go` |
| Vault secret value | Only by the reveal call, which needs a reason and is audited | `internal/vault` |

## Related protocol rules

| Rule | Source |
|---|---|
| SAML messages signed with RSA-SHA1, or with a SHA-1 digest, are refused unless `SAML_ALLOW_SHA1=true`. | `internal/oauth/saml_signing.go` |
| `GET /oauth/logout` from a signed-in browser asks for confirmation, unless the request carries an ID token of that person or a bearer token. | `internal/oauth/logout_confirm.go` |

## Not covered

- There is no single policy document generated from the code. Rules live in
  middleware, handlers, database policies and the OPA policy.
- Route-by-route tests are not described here for every service.
- OPA does not run in identity, access, oauth or audit services.
- OPA receives no resource owner or resource tenant; ownership is checked in the
  services and tenancy in the database.
- AI agent credentials are listed above, but no authorization rule is stated
  for them.
- The rules are those of a production install (`APP_ENV=production`).
  Development settings differ and are not for real data.
- There is no general attribute-level permission model. Field rules are those
  written in each handler.
- Network-layer and overlay (OpenZiti) policies are outside this document.
