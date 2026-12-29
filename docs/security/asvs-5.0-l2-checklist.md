# OWASP ASVS 5.0 level 2 checklist

**Assessment date: 2026-12-29.** This is a self-assessment by the project, not an
audit. No independent party has verified it, and it is not a certification. A
status is a judgement from reading the code, the shipped configuration and the
documents in this repository; the running system was not tested for this list.

It covers every level 1 and level 2 requirement of the OWASP Application Security
Verification Standard (ASVS) 5.0. The requirements are paraphrased here in short;
read the standard for their exact wording. ASVS is by the
[OWASP Foundation](https://owasp.org/www-project-application-security-verification-standard/)
and is licensed
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
The paraphrases are adapted from it under the same licence.

## Counts

| Status | Level 1 | Level 2 | Total |
|---|---|---|---|
| Met | 53 | 104 | 157 |
| Partly met | 17 | 61 | 78 |
| Not met | 0 | 1 | 1 |
| Not applicable | 0 | 17 | 17 |
| All | 70 | 183 | 253 |

## Reading the tables

- **Met**: the evidence column names code, configuration or a document that
  supports it. It is where to start checking, not a proof.
- **Partly met** and **Not met**: the note is either `planned`, or
  `deployment choice` with the document that describes what an operator decides.
  Details are not published here. To report a vulnerability, see
  [SECURITY.md](../../SECURITY.md).
- **Not applicable**: the product lacks the feature the requirement is about.

A requirement is not marked Met without evidence.

## How to update

1. When a change affects a requirement, edit its row in the same pull request.
   Check the code again; do not copy an old status.
2. Update the counts table, and the assessment date when the whole list has been
   reviewed again.
3. Run `bash scripts/check-asvs-checklist.sh`. CI runs it on every change. It
   checks that each ID appears once, each status is one of the four, the counts
   match the rows, each evidence path exists, and Partly met and Not met rows
   carry only the neutral note.


## V1 Encoding and Sanitization

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V1.1.1 | 2 | Decode input once, into one canonical form, before it is processed | Met | `internal/access/path_ambiguity.go`, `internal/oauth/saml_inbound.go` |
| V1.1.2 | 2 | Encode output as the last step, for the interpreter that reads it | Met | `internal/oauth/saml.go`, `internal/access/refusal_page.go` |
| V1.2.1 | 1 | Context-correct encoding in HTTP, HTML and XML output | Met | `internal/sms/providers_tr.go`, `internal/oauth/saml.go` |
| V1.2.2 | 1 | Encode untrusted data in URLs and allow only safe protocols | Met | `internal/oauth/saml_sp.go`, `internal/admin/app_link.go`, `internal/admin/developer.go` |
| V1.2.3 | 1 | Encode data placed in JavaScript and JSON | Met | `internal/access/details_json.go` |
| V1.2.4 | 1 | Database queries are parameterized | Met | `internal/admin/service.go`, `internal/oauth/saml_sp.go` |
| V1.2.5 | 1 | No OS command injection | Met | `internal/backup/backup.go`, `internal/admin/handlers/selfheal.go` |
| V1.2.6 | 2 | No LDAP injection | Met | `internal/directory/ldap.go` |
| V1.2.7 | 2 | No XPath injection | Not applicable | No XPath query is built from input |
| V1.2.8 | 2 | LaTeX processing is configured safely | Not applicable | No LaTeX processing |
| V1.2.9 | 2 | Escape input used in regular expressions | Met | `internal/access/browzer_targets.go` |
| V1.3.1 | 1 | Sanitize untrusted HTML from editors | Partly met | planned |
| V1.3.2 | 1 | No eval or dynamic code execution on input | Met | `internal/access/policy_dsl.go` |
| V1.3.3 | 2 | Sanitize data before a dangerous context | Partly met | planned |
| V1.3.4 | 2 | Sanitize user-supplied SVG | Not applicable | No upload or inline rendering of user SVG |
| V1.3.5 | 2 | Sanitize user-supplied stylesheets and template languages | Partly met | planned |
| V1.3.6 | 2 | Protect against server-side request forgery with an allowlist | Partly met | planned |
| V1.3.7 | 2 | No templates built from untrusted input | Met | `internal/admin/email_templates.go`, `internal/email/custom.go` |
| V1.3.8 | 2 | No JNDI injection | Not applicable | No JNDI; the services are written in Go |
| V1.3.9 | 2 | No memcache injection | Not applicable | Memcache is not used |
| V1.3.10 | 2 | Untrusted text is not used as a format string | Met | `internal/email/service.go` |
| V1.3.11 | 2 | No SMTP or IMAP injection | Met | `internal/email/service.go` |
| V1.4.1 | 2 | Memory-safe handling of strings and buffers | Met | `go.mod` |
| V1.4.2 | 2 | Range and sign checks against integer overflow | Partly met | planned |
| V1.4.3 | 2 | Memory and resources are released | Met | `internal/access/remote_support_recording.go`, `internal/backup/backup.go` |
| V1.5.1 | 1 | XML parsers do not resolve external entities | Met | `internal/oauth/saml.go` |
| V1.5.2 | 2 | Untrusted data is deserialized into known types | Met | `internal/access/network_resources_handlers.go`, `internal/admin/audit_archival.go` |

## V2 Validation and Business Logic

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V2.1.1 | 1 | Input validation rules are documented | Met | `docs/security/input-rules.md` |
| V2.1.2 | 2 | Rules for combined data items are documented | Met | `docs/security/input-rules.md` |
| V2.1.3 | 2 | Business limits are documented, per user and global | Met | `docs/security/authentication-and-limits.md` |
| V2.2.1 | 1 | Input is validated against business expectations | Partly met | planned |
| V2.2.2 | 1 | Validation is enforced at a trusted server layer | Met | `internal/access/quick_links.go`, `internal/common/middleware/validation.go` |
| V2.2.3 | 2 | Combinations of related values are checked | Met | `docs/security/input-rules.md`, `internal/access/pam_entries.go` |
| V2.3.1 | 1 | Business flows run in order, without skipped steps | Met | `internal/oauth/passwordless_phone.go`, `internal/oauth/mfa_enroll_inline.go` |
| V2.3.2 | 2 | Documented business limits are implemented | Met | `docs/security/authentication-and-limits.md`, `internal/access/pam_checkout_control.go` |
| V2.3.3 | 2 | Business operations succeed entirely or roll back | Partly met | planned |
| V2.3.4 | 2 | Limited resources are locked against double use | Met | `internal/access/pam_checkout_control.go`, `internal/access/pam_entries.go` |
| V2.4.1 | 2 | Anti-automation controls on costly or abusable functions | Met | `cmd/access-service/main.go`, `internal/common/config/config.go` |

## V3 Web Frontend Security

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V3.2.1 | 1 | Responses are not rendered in an unintended context | Met | `internal/common/middleware/security.go`, `internal/access/agent_commands.go` |
| V3.2.2 | 1 | Text is rendered as text, not HTML | Met | `web/admin-console/src/lib/auth.tsx`, `internal/oauth/saml.go` |
| V3.3.1 | 1 | Cookies are Secure and prefixed | Met | `internal/oauth/browser_session.go`, `internal/common/gatecookie/gatecookie.go` |
| V3.3.2 | 2 | Cookie SameSite fits the purpose | Met | `internal/oauth/console_token.go`, `internal/oauth/browser_session.go` |
| V3.3.3 | 2 | Host-only cookies use the __Host- prefix | Met | `internal/common/gatecookie/gatecookie.go`, `internal/access/gate_cookies.go` |
| V3.3.4 | 2 | Session cookies are HttpOnly and not exposed to scripts | Met | `internal/oauth/console_token.go` |
| V3.4.1 | 1 | Strict-Transport-Security on all responses | Partly met | planned |
| V3.4.2 | 1 | CORS allows only trusted origins | Met | `cmd/access-service/main.go`, `internal/common/middleware/middleware.go` |
| V3.4.3 | 2 | Restrictive Content-Security-Policy on responses | Partly met | planned |
| V3.4.4 | 2 | X-Content-Type-Options nosniff on responses | Met | `deployments/docker/nginx/site.conf.template`, `internal/common/middleware/security.go` |
| V3.4.5 | 2 | A referrer policy is set | Met | `deployments/docker/nginx/site.conf.template`, `deployments/docker/nginx/admin-console.conf` |
| V3.4.6 | 2 | frame-ancestors restricts embedding | Met | `deployments/docker/nginx/admin-console.conf`, `internal/access/proxy_headers.go` |
| V3.5.1 | 1 | Cross-site requests to sensitive functions are refused | Met | `internal/common/middleware/csrf_floor.go`, `internal/oauth/console_token.go` |
| V3.5.2 | 1 | Preflight protection cannot be bypassed | Met | `internal/common/middleware/middleware.go`, `internal/oauth/console_token.go` |
| V3.5.3 | 1 | Sensitive functions use unsafe HTTP methods or check the request source | Met | `internal/oauth/logout_confirm.go`, `internal/oauth/service.go` |
| V3.5.4 | 2 | Separate applications use separate hostnames | Partly met | planned |
| V3.5.5 | 2 | postMessage input is checked by origin and syntax | Not applicable | postMessage is not used |
| V3.7.1 | 2 | Only supported client-side technologies are used | Partly met | planned |
| V3.7.2 | 2 | Automatic redirects to other hosts follow an allowlist | Met | `internal/oauth/authorize.go`, `internal/access/service.go` |

## V4 API and Web Service

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V4.1.1 | 1 | Content-Type with charset on every response body | Partly met | planned |
| V4.1.2 | 2 | Only browser-facing endpoints redirect HTTP to HTTPS | Partly met | planned |
| V4.1.3 | 2 | Clients cannot override headers set by intermediaries | Partly met | planned |
| V4.2.1 | 2 | HTTP message boundaries are handled consistently | Met | `internal/server/http.go`, `deployments/docker/nginx/site.conf.template` |
| V4.3.1 | 2 | GraphQL query cost is limited | Not applicable | No GraphQL API |
| V4.3.2 | 2 | GraphQL introspection is off in production | Not applicable | No GraphQL API |
| V4.4.1 | 1 | WebSockets use TLS | Partly met | planned |
| V4.4.2 | 2 | The WebSocket handshake checks Origin | Met | `internal/access/ws_origin.go` |
| V4.4.3 | 2 | Dedicated WebSocket tokens follow session rules | Met | `internal/wsticket/wsticket.go`, `internal/access/ws_connect.go` |
| V4.4.4 | 2 | WebSocket tokens come from an authenticated HTTPS session | Met | `internal/access/service.go`, `internal/audit/stream.go` |

## V5 File Handling

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V5.1.1 | 2 | Upload types, extensions, sizes and handling are documented | Partly met | planned |
| V5.2.1 | 1 | File size is limited to what can be processed | Met | `internal/access/remote_support_recording.go`, `cmd/access-service/main.go` |
| V5.2.2 | 1 | Uploaded files match their extension and content type | Partly met | planned |
| V5.2.3 | 2 | Compressed files are bounded before unpacking | Not applicable | No upload feature accepts an archive |
| V5.3.1 | 1 | Uploaded files are never executed by the server | Met | `internal/access/remote_support_recording.go` |
| V5.3.2 | 1 | File paths are built from trusted data | Met | `internal/access/remote_support_recording.go`, `internal/access/downloads.go` |
| V5.4.1 | 2 | Submitted file names are ignored or validated on download | Met | `internal/access/downloads.go`, `internal/access/agent_commands.go` |
| V5.4.2 | 2 | Served file names are encoded or sanitized | Met | `internal/audit/compliance_enhanced.go`, `internal/audit/service.go` |
| V5.4.3 | 2 | Untrusted files are scanned for malware | Not met | planned |

## V6 Authentication

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V6.1.1 | 1 | Defences against password attacks are documented | Met | `docs/security/authentication-and-limits.md` |
| V6.1.2 | 2 | A list of context-specific words is documented | Partly met | planned |
| V6.1.3 | 2 | All sign-in pathways and their controls are documented | Met | `docs/security/authentication-and-limits.md` |
| V6.2.1 | 1 | Passwords are at least 8 characters | Met | `internal/identity/password_rules.go` |
| V6.2.2 | 1 | Users can change their password | Met | `internal/identity/service.go` |
| V6.2.3 | 1 | Password change asks for the current password | Met | `internal/identity/service.go` |
| V6.2.4 | 1 | New passwords are checked against common passwords | Partly met | planned |
| V6.2.5 | 1 | No composition rules | Met | `internal/identity/password_rules.go` |
| V6.2.6 | 1 | Password fields are masked | Met | `web/admin-console/src/pages/login.tsx`, `web/admin-console/src/pages/reset-password.tsx` |
| V6.2.7 | 1 | Paste and password managers are allowed | Met | `web/admin-console/src/pages/login.tsx`, `web/admin-console/src/pages/accept-invite.tsx` |
| V6.2.8 | 1 | Passwords are verified exactly as received | Met | `internal/common/pwhash/pwhash.go`, `internal/oauth/service.go` |
| V6.2.9 | 2 | Passwords of 64 characters or more are allowed | Met | `internal/identity/passwords.go` |
| V6.2.10 | 2 | No periodic password rotation is forced | Met | `internal/identity/passwords.go` |
| V6.2.11 | 2 | Context-specific words are refused in passwords | Met | `internal/identity/password_rules.go`, `internal/identity/password_rules_test.go` |
| V6.2.12 | 2 | New passwords are checked against breached passwords | Met | `internal/identity/password_rules.go`, `internal/identity/passwords.go` |
| V6.3.1 | 1 | Password attack controls work as documented | Met | `docs/security/authentication-and-limits.md`, `internal/common/middleware/ratelimit.go` |
| V6.3.2 | 1 | No enabled default accounts | Partly met | deployment choice, see `docs/SECURITY-HARDENING.md` |
| V6.3.3 | 2 | Multi-factor authentication is required | Partly met | deployment choice, see `docs/security/authentication-and-limits.md` |
| V6.3.4 | 2 | No undocumented pathway, and controls are consistent across pathways | Met | `docs/security/authentication-and-limits.md`, `internal/oauth/passwordless_mfa.go` |
| V6.4.1 | 1 | Initial passwords and activation codes are random and short-lived | Met | `internal/identity/service.go`, `internal/oauth/password_change.go` |
| V6.4.2 | 1 | No password hints or secret questions | Met | `internal/identity/service.go` |
| V6.4.3 | 2 | Password reset does not bypass multi-factor authentication | Met | `internal/identity/service.go` |
| V6.4.4 | 2 | Replacing a lost factor needs identity proofing | Partly met | deployment choice, see `docs/security/input-rules.md` |
| V6.5.1 | 2 | One-time codes and lookup secrets work once | Met | `internal/oauth/service.go`, `internal/oauth/stepup.go` |
| V6.5.2 | 2 | Low-entropy lookup secrets are stored with a slow, salted hash | Met | `internal/identity/service.go`, `internal/migrations/sql_v278.go` |
| V6.5.3 | 2 | Codes and seeds come from a secure random generator | Met | `internal/identity/otp.go`, `internal/identity/service.go` |
| V6.5.4 | 2 | Codes have at least 20 bits of entropy | Met | `internal/sms/config_bridge.go`, `internal/identity/sms_config_watcher.go` |
| V6.5.5 | 2 | Out-of-band codes and one-time passwords have a short lifetime | Partly met | planned |
| V6.6.1 | 2 | Phone codes only for verified numbers, with alternatives and a risk notice | Met | `internal/identity/otp.go`, `web/admin-console/src/i18n/locales/en.ts` |
| V6.6.2 | 2 | Out-of-band codes are bound to the request they were made for | Partly met | planned |
| V6.6.3 | 2 | Code guessing is rate limited | Met | `internal/identity/otp.go` |
| V6.8.1 | 2 | One identity provider cannot spoof a user of another | Partly met | planned |
| V6.8.2 | 2 | Signatures on assertions are always checked | Met | `internal/oauth/sso_federation.go`, `internal/federation/oidcrp/verify.go` |
| V6.8.3 | 2 | SAML assertions are accepted once | Not applicable | No sign-in through an upstream SAML identity provider |
| V6.8.4 | 2 | Required authentication strength from an identity provider is checked | Met | `internal/oauth/sso_federation.go` |

## V7 Session Management

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V7.1.1 | 2 | Session timeouts and their reasons are documented | Met | `docs/security/authentication-and-limits.md` |
| V7.1.2 | 2 | The concurrent session limit and its behaviour are documented | Met | `docs/security/authentication-and-limits.md`, `internal/oauth/session_limit.go` |
| V7.1.3 | 2 | Federated session systems and their coordination are documented | Met | `docs/security/authentication-and-limits.md` |
| V7.2.1 | 1 | Session tokens are verified by the backend | Met | `internal/common/middleware/middleware.go` |
| V7.2.2 | 1 | Session tokens are generated per session, not static keys | Met | `internal/oauth/service.go`, `internal/oauth/browser_session.go` |
| V7.2.3 | 1 | Reference tokens are unique and random | Met | `internal/oauth/browser_session.go`, `internal/access/service.go` |
| V7.2.4 | 1 | A new token is issued at sign-in and the current one is ended | Partly met | planned |
| V7.3.1 | 2 | Inactivity timeout | Met | `internal/oauth/session_worker.go`, `internal/oauth/session_policy.go` |
| V7.3.2 | 2 | Absolute session lifetime | Met | `internal/oauth/session_worker.go`, `internal/oauth/session_policy.go` |
| V7.4.1 | 1 | An ended session cannot be used again | Met | `internal/common/middleware/revoked_token.go`, `internal/revocation/revocation.go` |
| V7.4.2 | 1 | Disabling or deleting an account ends its sessions | Partly met | planned |
| V7.4.3 | 2 | Other sessions can be ended after a factor changes | Met | `web/admin-console/src/pages/user-profile.tsx`, `internal/identity/service.go` |
| V7.4.4 | 2 | Every signed-in page offers sign-out | Partly met | planned |
| V7.4.5 | 2 | Administrators can end one user's sessions or all sessions | Met | `internal/admin/sessions.go`, `internal/admin/service.go` |
| V7.5.1 | 2 | Full re-authentication before changing sensitive account data | Partly met | planned |
| V7.5.2 | 2 | Users re-authenticate to end their sessions | Partly met | planned |
| V7.6.1 | 2 | Session lifetime between provider and applications behaves as documented | Met | `docs/OAUTH-OIDC.md`, `internal/oauth/browser_session.go` |
| V7.6.2 | 2 | No new application session without consent or an explicit action | Partly met | planned |

## V8 Authorization

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V8.1.1 | 1 | Function-level and data-level authorization rules are documented | Met | `docs/security/authorization-rules.md` |
| V8.1.2 | 2 | Field-level authorization rules are documented | Met | `docs/security/authorization-rules.md` |
| V8.2.1 | 1 | Function access needs explicit permission | Met | `internal/common/middleware/middleware.go`, `internal/common/middleware/api_key_scope.go` |
| V8.2.2 | 1 | Data access needs explicit permission on the item | Met | `internal/identity/service.go`, `internal/identity/handlers_mfa.go` |
| V8.2.3 | 2 | Field access needs explicit permission | Met | `internal/identity/service.go` |
| V8.3.1 | 1 | Authorization is enforced on the server | Met | `internal/identity/service.go`, `internal/governance/service.go` |
| V8.4.1 | 2 | Tenants are isolated | Met | `internal/common/database/rls.go`, `internal/migrations/sql_v37.go` |

## V9 Self-contained Tokens

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V9.1.1 | 1 | Token signatures are verified before use | Met | `internal/common/middleware/middleware.go`, `internal/oauth/service.go` |
| V9.1.2 | 1 | Token algorithms are allowlisted | Met | `internal/common/middleware/middleware.go`, `internal/oauth/service.go` |
| V9.1.3 | 1 | Verification keys come from trusted, configured sources | Met | `internal/common/jwksverify/jwksverify.go` |
| V9.2.1 | 1 | Token validity times are enforced | Met | `internal/common/middleware/middleware.go`, `internal/common/jwksverify/jwksverify.go` |
| V9.2.2 | 2 | Token type and purpose are checked | Partly met | planned |
| V9.2.3 | 2 | Token audience is checked | Partly met | planned |
| V9.2.4 | 2 | Tokens name a unique audience | Partly met | planned |

## V10 OAuth and OIDC

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V10.1.1 | 2 | Tokens reach only the components that need them | Met | `web/admin-console/src/lib/access-token.ts`, `internal/oauth/console_token.go` |
| V10.1.2 | 2 | The client accepts only responses to its own flow | Met | `internal/oauth/flow_cookie.go`, `internal/oauth/sso_federation.go` |
| V10.2.1 | 2 | The OAuth client resists request forgery in the code flow | Met | `internal/oauth/flow_cookie.go`, `internal/oauth/social_login.go` |
| V10.2.2 | 2 | Defence against authorization server mix-up | Partly met | planned |
| V10.3.1 | 2 | Resource servers accept only tokens meant for them | Partly met | planned |
| V10.3.2 | 2 | Resource servers enforce delegated authorization claims | Partly met | planned |
| V10.3.3 | 2 | Users are identified by claims that cannot be reassigned | Met | `internal/common/middleware/middleware.go`, `internal/oauth/service.go` |
| V10.3.4 | 2 | Resource servers check required authentication strength and age | Partly met | planned |
| V10.4.1 | 1 | Redirect URIs match a registered list exactly | Met | `internal/oauth/authorize.go` |
| V10.4.2 | 1 | A code works once and reuse revokes its tokens | Met | `internal/oauth/code_replay.go`, `internal/common/middleware/revoked_token.go` |
| V10.4.3 | 1 | Authorization codes are short-lived | Met | `internal/oauth/authorize.go` |
| V10.4.4 | 1 | A client may use only the grants it needs | Partly met | planned |
| V10.4.5 | 1 | Refresh token replay is mitigated for public clients | Partly met | planned |
| V10.4.6 | 2 | PKCE protects the code grant | Partly met | planned |
| V10.4.7 | 2 | Dynamically registered clients are constrained | Partly met | planned |
| V10.4.8 | 2 | Refresh tokens have an absolute expiry | Partly met | planned |
| V10.4.9 | 2 | Users can revoke refresh and reference tokens | Met | `internal/identity/handlers_selfservice.go`, `internal/identity/service.go` |
| V10.4.10 | 2 | Confidential clients authenticate on backchannel requests | Partly met | planned |
| V10.4.11 | 2 | Clients get only the scopes they need | Met | `internal/oauth/dcr.go`, `internal/oauth/sso_federation.go` |
| V10.5.1 | 2 | ID Token replay is prevented with a nonce | Met | `internal/oauth/sso_federation.go`, `internal/federation/oidcrp/verify.go` |
| V10.5.2 | 2 | Users are identified by a claim that is not reassigned | Partly met | planned |
| V10.5.3 | 2 | Authorization server metadata cannot impersonate another issuer | Met | `internal/federation/oidcrp/discovery.go` |
| V10.5.4 | 2 | The ID Token audience is checked | Met | `internal/federation/oidcrp/verify.go` |
| V10.5.5 | 2 | Received back-channel logout tokens are validated | Not applicable | No endpoint receives logout tokens as a relying party |
| V10.6.1 | 2 | Only safe response modes are allowed | Met | `internal/oauth/service.go` |
| V10.6.2 | 2 | Logout cannot be forced on a user | Met | `internal/oauth/logout_confirm.go`, `internal/oauth/service.go` |
| V10.7.1 | 2 | The user consents to each authorization | Partly met | planned |
| V10.7.2 | 2 | The consent screen is clear about access, client and duration | Met | `web/admin-console/src/pages/login.tsx`, `web/admin-console/src/i18n/locales/en.ts` |
| V10.7.3 | 2 | Users can review, modify and revoke consents | Partly met | planned |

## V11 Cryptography

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V11.1.1 | 2 | A key management policy and lifecycle are documented | Partly met | planned |
| V11.1.2 | 2 | A cryptographic inventory is maintained | Met | `docs/security/cryptography.md` |
| V11.2.1 | 2 | Validated cryptographic libraries are used | Met | `internal/common/secretcrypt/secretcrypt.go`, `internal/common/pwhash/pwhash.go` |
| V11.2.2 | 2 | Algorithms and parameters can be replaced | Partly met | planned |
| V11.2.3 | 2 | At least 128 bits of security everywhere | Partly met | planned |
| V11.3.1 | 1 | No insecure block modes or padding | Met | `internal/common/secretcrypt/secretcrypt.go`, `internal/oauth/saml_encrypt.go` |
| V11.3.2 | 1 | Only approved ciphers and modes | Met | `internal/common/secretcrypt/secretcrypt.go`, `internal/vault/crypto.go` |
| V11.3.3 | 2 | Encrypted data is authenticated | Met | `internal/common/secretcrypt/secretcrypt.go`, `internal/vault/crypto.go` |
| V11.4.1 | 1 | Only approved hash functions | Partly met | planned |
| V11.4.2 | 2 | Passwords are stored with a slow key derivation function | Met | `internal/common/pwhash/pwhash.go` |
| V11.4.3 | 2 | Signature and integrity hashes are collision resistant | Met | `internal/oauth/saml_signing.go` |
| V11.4.4 | 2 | Keys derived from passwords use key stretching | Met | `internal/backup/backup.go` |
| V11.5.1 | 2 | Unguessable values have 128 bits from a secure generator | Met | `internal/identity/service.go`, `internal/access/agent_api.go` |
| V11.6.1 | 2 | Approved algorithms for key generation and signatures | Met | `internal/signingkeys/store.go`, `internal/access/ssh_ca.go` |

## V12 Secure Communication

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V12.1.1 | 1 | Only current TLS versions | Met | `deployments/docker/nginx/site.conf.template`, `internal/common/tlsutil/tlsutil.go` |
| V12.1.2 | 2 | Only recommended cipher suites | Met | `deployments/docker/nginx/site.conf.template`, `deployments/docker/nginx/apps.conf.template` |
| V12.1.3 | 2 | Client certificates are validated before use as identity | Not applicable | Client certificate identity is not used to authenticate or authorize |
| V12.2.1 | 1 | TLS on all client connections, with no fallback | Partly met | deployment choice, see `docs/docs/deployment/kubernetes.md` |
| V12.2.2 | 1 | Publicly trusted certificates on external services | Partly met | deployment choice, see `docs/docs/deployment/kubernetes.md` |
| V12.3.1 | 2 | Encrypted protocols for all inbound and outbound connections | Partly met | planned |
| V12.3.2 | 2 | TLS clients validate server certificates | Partly met | planned |
| V12.3.3 | 2 | TLS between internal HTTP services | Partly met | planned |
| V12.3.4 | 2 | Internal TLS trusts only the intended certificates | Partly met | planned |

## V13 Configuration

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V13.1.1 | 2 | All communication needs are documented | Met | `docs/security/data-classification.md`, `docs/host-firewall-baseline.md` |
| V13.2.1 | 2 | Backend components authenticate with short-lived or certificate credentials | Partly met | planned |
| V13.2.2 | 2 | Backend accounts have least privilege | Partly met | planned |
| V13.2.3 | 2 | Service credentials are not defaults | Met | `deployments/docker/guacamole-admin-password.sh`, `deployments/docker/docker-compose.pam-broker.yml` |
| V13.2.4 | 2 | Outbound destinations are allowlisted | Partly met | planned |
| V13.2.5 | 2 | The server has an allowlist of what it may request | Partly met | planned |
| V13.3.1 | 2 | Backend secrets are kept in a secrets manager | Partly met | deployment choice, see `docs/docs/deployment/kubernetes.md` |
| V13.3.2 | 2 | Secret access follows least privilege | Partly met | planned |
| V13.4.1 | 1 | No source control metadata is deployed or reachable | Met | `.dockerignore`, `deployments/docker/Dockerfile.admin-console` |
| V13.4.2 | 2 | Debug modes are off in production | Met | `deployments/docker/docker-compose.prod.yml`, `cmd/identity-service/main.go` |
| V13.4.3 | 2 | No directory listings | Met | `deployments/docker/nginx/admin-console.conf` |
| V13.4.4 | 2 | HTTP TRACE is not supported | Met | `internal/access/proxy_headers.go`, `deployments/docker/nginx/nginx.conf` |
| V13.4.5 | 2 | Documentation and monitoring endpoints are not exposed by accident | Met | `deployments/docker/nginx/site.conf.template` |

## V14 Data Protection

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V14.1.1 | 2 | Sensitive data is identified and classified | Met | `docs/security/data-classification.md` |
| V14.1.2 | 2 | Each protection level has documented requirements | Met | `docs/security/data-classification.md` |
| V14.2.1 | 1 | No sensitive data in URLs | Partly met | planned |
| V14.2.2 | 2 | Sensitive data is not cached in server components | Met | `deployments/docker/nginx/site.conf.template` |
| V14.2.3 | 2 | Sensitive data is not sent to untrusted parties | Met | `internal/risk/service.go` |
| V14.2.4 | 2 | Controls match the documented protection levels | Partly met | planned |
| V14.3.1 | 1 | Client storage is cleared when the session ends | Met | `web/admin-console/src/lib/auth.tsx`, `web/admin-console/src/lib/access-token.ts` |
| V14.3.2 | 2 | Anti-caching headers on sensitive responses | Met | `internal/common/middleware/security.go`, `internal/oauth/nostore.go` |
| V14.3.3 | 2 | Browser storage holds no sensitive data but session tokens | Met | `web/admin-console/src/lib/auth.tsx`, `web/admin-console/src/lib/pam-session-handoff.ts` |

## V15 Secure Coding and Architecture

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V15.1.1 | 1 | Remediation and update time frames are documented | Met | `SECURITY.md` |
| V15.1.2 | 2 | A third-party component inventory is kept | Met | `.github/workflows/docker.yml`, `go.mod` |
| V15.1.3 | 2 | Resource-demanding functions and their protection are documented | Met | `docs/security/authentication-and-limits.md` |
| V15.2.1 | 1 | Components are within the documented time frames | Met | `SECURITY.md`, `.github/workflows/security-scan.yml` |
| V15.2.2 | 2 | Defences against resource exhaustion are in place | Partly met | deployment choice, see `docs/security/authentication-and-limits.md` |
| V15.2.3 | 2 | Production exposes no test or unneeded functionality | Met | `internal/identity/service.go` |
| V15.3.1 | 1 | Only the needed fields are returned | Partly met | planned |
| V15.3.2 | 2 | Outbound calls do not follow redirects unless intended | Partly met | planned |
| V15.3.3 | 2 | Protection against mass assignment | Partly met | planned |
| V15.3.4 | 2 | The original client address is passed on reliably | Partly met | deployment choice, see `docs/docs/deployment/kubernetes.md` |
| V15.3.5 | 2 | Types are explicit and comparisons strict | Met | `web/admin-console/tsconfig.json`, `internal/common/middleware/middleware.go` |
| V15.3.6 | 2 | No prototype pollution | Met | `web/admin-console/src/lib/api.ts` |
| V15.3.7 | 2 | Defence against HTTP parameter pollution | Met | `internal/oauth/service.go`, `internal/common/middleware/query_param_census_test.go` |

## V16 Security Logging and Error Handling

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V16.1.1 | 2 | A logging inventory is kept | Met | `docs/security/logging-inventory.md` |
| V16.2.1 | 2 | Log entries carry when, where, who and what | Met | `internal/common/logger/logger.go`, `internal/audit/service.go` |
| V16.2.2 | 2 | Time sources are synchronized and timestamps carry a zone | Partly met | deployment choice, see `docs/security/logging-inventory.md` |
| V16.2.3 | 2 | Logs go only to documented destinations | Met | `docs/security/logging-inventory.md` |
| V16.2.4 | 2 | Logs can be read by the log processor | Met | `internal/common/logger/logger.go`, `internal/audit/siem_sinks.go` |
| V16.2.5 | 2 | Sensitive data is logged according to its protection level | Partly met | planned |
| V16.3.1 | 2 | All authentication operations are logged, with the factor type | Partly met | planned |
| V16.3.2 | 2 | Failed authorization attempts are logged | Met | `internal/common/logger/logger.go`, `internal/common/middleware/opa.go` |
| V16.3.3 | 2 | Documented security events and bypass attempts are logged | Met | `docs/security/logging-inventory.md`, `internal/common/middleware/ratelimit.go` |
| V16.3.4 | 2 | Unexpected errors and control failures are logged | Partly met | planned |
| V16.4.1 | 2 | Log entries are encoded against injection | Met | `internal/audit/siem_sinks.go`, `internal/common/logsafe/logsafe.go` |
| V16.4.2 | 2 | Logs are protected from access and change | Partly met | planned |
| V16.4.3 | 2 | Logs are sent securely to a separate system | Partly met | deployment choice, see `docs/security/logging-inventory.md` |
| V16.5.1 | 2 | Errors return generic messages | Partly met | planned |
| V16.5.2 | 2 | The application stays safe when an external resource fails | Met | `internal/webhooks/service.go`, `deployments/docker/nginx/site.conf.template` |
| V16.5.3 | 2 | Failures are closed, not open | Partly met | planned |

## V17 WebRTC

| ID | Level | Requirement (short) | Status | Evidence or note |
|---|---|---|---|---|
| V17.1.1 | 2 | TURN does not relay to reserved addresses | Not applicable | No TURN server is shipped |
| V17.2.1 | 2 | The DTLS certificate key is managed by policy | Not applicable | No media server is shipped |
| V17.2.2 | 2 | The media server uses approved DTLS suites | Not applicable | No media server is shipped |
| V17.2.3 | 2 | SRTP authentication is checked at the media server | Not applicable | No media server is shipped |
| V17.2.4 | 2 | The media server survives malformed SRTP | Not applicable | No media server is shipped |
| V17.3.1 | 2 | Signaling is rate limited against floods | Met | `internal/access/remote_support_api.go`, `internal/access/remote_support_messages_test.go` |
| V17.3.2 | 2 | Signaling survives malformed messages | Met | `internal/access/remote_support_api.go`, `internal/access/remote_support_messages_test.go` |
