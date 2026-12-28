# Input rules

For operators and reviewers of an ASVS 5.0 level 2 review (2.1.1, 2.1.2, 2.2.3, 6.4.4).
It describes the code as it is. Paths are relative to the repository root.

The server decides; checks in the console only help the person typing. A value
that breaks a rule is refused with 400 and nothing is stored. SQL values are
always bound as parameters.

## Single values

| Value | Rule | Source |
|---|---|---|
| Record identifiers | UUID | The column type; handlers that build a key from one check it first |
| Email address in an invitation | Contains `@`, at most 254 characters | `internal/admin/service.go` |
| Password | Length and rules of the organization, not a common or breached one, not the user's name or address | `internal/identity/password_rules.go` |
| Application address in the portal | `http` or `https`, or no scheme | `internal/admin/app_link.go` |
| SAML ACS and logout address | Absolute `http` or `https` | `internal/oauth/saml_sp.go` |
| OAuth redirect address | Must match one registered for the client | `internal/oauth/service.go` |
| Quick link | A web address | `internal/access/quick_links.go` |
| Host names and network targets | DNS name, address or CIDR; addresses of the platform itself are refused | `internal/access/network_resources.go`, `network_platform_addr.go` |
| Branding domain | A domain name | `internal/admin/tenant_branding.go` |
| API key scope | `read:` or `write:` and a resource | `internal/common/middleware/api_key_scope.go` |
| Sign-in and QR session tokens in requests | 32 to 128 URL-safe characters, or a UUID | `internal/oauth/handlers_passwordless.go` |
| MAC address | Normalized before it is compared | `internal/access/device_health.go` |

## Values checked together

| Values | Rule | Source |
|---|---|---|
| PAM entry type and its fields | Each type has its own required fields | `internal/access/pam_entries.go` |
| Agent check and its parameters | Name, type, parameters, severity and platform must fit one catalogue entry | `internal/access/posturevocab` |
| Agent command and its arguments | Arguments are checked against the command | `internal/access/agent_commands.go` |
| CORS preflight mode and allowed origins | A mode that needs origins must have them | `internal/access/app_hosts.go` |
| Route policy expression | Must parse before the route is stored | `internal/access/policy_dsl.go` |
| Upstream pool algorithm, hash key and health path | Must fit each other | `internal/access/upstream_pools_handlers.go` |
| MFA policy conditions, methods and grace period | A grace period needs methods | `internal/admin/mfa_policy_conditions.go` |
| Reusable enrollment token, use cap and tags | Cap and tags only on a reusable token | `internal/access/agent_api.go` |
| Directory connection | Fields required by the directory's type | `internal/admin/service.go` |
| QR code and sign-in | The code works only for the sign-in it was drawn for | `internal/oauth/handlers_passwordless.go` |
| Settings at start | Combinations refused in production | `internal/common/config/config.go`, `security_check.go` |

A new rule belongs beside the handler that accepts the value, with a test for a
value it accepts and one it refuses, and a row here.

## Resetting a person's second factor

`POST /api/v1/identity/users/:id/mfa/reset` removes a person's factors. The
server checks the administrator's role and, with `STEPUP_GATE=enforce`, their
own recent second factor; it does not and cannot check who asked. Before using it:

1. Do not act on a message alone. Call the person back on a number already on
   record, or see them in person or on video.
2. Confirm who they are with two facts that are not in their profile, or have
   their manager confirm.
3. Reset only the factor that was lost, and write the request's reference in
   your ticket system. The reset is in the audit log as `mfa.admin_reset`.
4. For an administrator's account, have a second administrator confirm.
5. Have the person enroll a new factor while you are still in contact.

## Not covered

- There is no single schema for all input. The OpenAPI files describe part of it.
- Free text (names, descriptions) has the database column's limit and no rule on
  characters; it is escaped when shown.
