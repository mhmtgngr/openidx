# Data classification

For operators and reviewers of an ASVS 5.0 level 2 review (14.1.1, 14.1.2, 14.2.4).
It describes the code in this repository. Paths are relative to the repository root.

## Protection levels

| Level | Name | What belongs here | Expected handling |
|---|---|---|---|
| L4 | Secret | Values that sign a caller in, sign tokens, or open other systems | Hash if only compared; encrypt if it must be read back; do not log |
| L3 | Confidential | Personal data, session recordings, audit and risk records | Tenant isolation, access by role, limited retention, care on export |
| L2 | Internal | Configuration, policy, inventory of applications and devices | Tenant isolation where the row belongs to a tenant, access by role |
| L1 | Public | Public keys, certificates, discovery metadata | Integrity only |

The table is the target. The inventory below says which controls exist for each store.

What each level asks for:

| Requirement | L4 | L3 | L2 | L1 |
|---|---|---|---|---|
| Encryption in the database | Hash or column encryption | Disk or volume encryption by the operator | Same as L3 | None |
| Encryption in transit | TLS | TLS | TLS | TLS |
| Integrity | Authenticated encryption | Audit records are chained by hash | Database constraints | Signature or TLS |
| In logs | Never | Identifiers only | Allowed | Allowed |
| Retention | Until used, replaced or expired | A period the operator sets | While in use | While in use |
| Export | Not exported | By an administrator, and audited | By an administrator | Free |

## Controls referred to below

| Short name | What it is | Source |
|---|---|---|
| RLS | PostgreSQL forced row-level security on `org_id` | `docs/SECURITY-TENANCY.md`, `internal/common/database/rls.go`, `internal/migrations` |
| Data key | AES-256-GCM with `ENCRYPTION_KEY`, or a keyring in `ENCRYPTION_KEYS`; `cmd/rekey` re-seals after rotation | `internal/common/secretcrypt/secretcrypt.go` |
| Vault key | AES-256-GCM with a per-version key derived from `VAULT_KEK` or `VAULT_KEKS` | `internal/vault/crypto.go` |
| Recording key | AES-256-GCM encryption of session recordings with `RECORDINGS_ENCRYPTION_KEY`, or a keyring in the configuration key `recordings_encryption_keys` | `internal/access/recording_crypto.go` |
| Password hash | Argon2id; older bcrypt hashes still verify and are upgraded at sign-in | `internal/common/pwhash/pwhash.go` |

Set a 32-byte data key and a vault key before storing real data. Services warn when the data key is not
usable. In production, configuration validation stops the start when either key is missing
(`internal/common/config/config.go`).

## L4: secrets

| Data | Table or store | Controls | Source |
|---|---|---|---|
| Login passwords | `users`, `password_history` | Password hash, RLS | `internal/identity/passwords.go` |
| MFA backup, bypass and phone codes; magic link tokens | `mfa_backup_codes`, `mfa_bypass_codes`, `phone_call_challenges`, `magic_links` | bcrypt, RLS | `internal/identity` |
| One-time codes by SMS or email | `mfa_otp_challenges` | Stored as a hash, expiry, attempt limit, RLS | `internal/identity/otp.go` |
| API keys and AI agent keys | `api_keys`, `ai_agent_credentials` | Stored as a hash, expiry, RLS | `internal/apikeys/service.go`, `internal/admin/ai_agents.go` |
| Agent, enrollment, registration and device-flow tokens | `enrolled_agents`, `agent_enrollment_tokens`, `oauth_registration_tokens`, `oauth_device_codes` | SHA-256, RLS | `internal/access/agent_api.go`, `internal/oauth/dcr.go`, `internal/oauth/device_flow.go` |
| Access proxy session tokens | `proxy_sessions` | Stored as a hash, expiry, RLS | `internal/access/service.go` |
| OAuth codes and tokens | `oauth_authorization_codes`, `oauth_access_tokens`, `oauth_refresh_tokens` | Expiry, RLS | `internal/oauth/service.go` |
| Account links sent to users | `password_reset_tokens`, `email_verification_tokens`, `user_invitations` | Expiry, RLS | `internal/identity/service.go` |
| OAuth client secrets | `oauth_clients` | Stored as a SHA-256 digest; RLS | `internal/oauth/oauth_client_store.go` |
| TOTP seeds | `mfa_totp` | Sealed (AES-256-GCM); RLS; left out of the data subject export | `internal/identity/service.go`, `internal/admin/privacy.go` |
| Push device tokens | `mfa_push_devices` | RLS; left out of the data subject export | `internal/identity/pushmfa.go`, `internal/admin/privacy.go` |
| Hardware token secrets | `hardware_tokens` | Data key, RLS | `internal/identity/hardware_token.go` |
| Token signing private keys | `oauth_signing_keys`, `eam_signing_keys` (installation-wide) | Data key | `internal/signingkeys/store.go`, `internal/oauth/eam_keys.go` |
| Identity provider and directory credentials | `identity_providers`, `directory_integrations` | Data key, RLS | `internal/identity/service.go`, `internal/directory/secrets.go` |
| Outbound SCIM, posture source and event stream credentials | `scim_target_apps`, `edr_posture_sources`, `ssf_streams` | Data key, RLS | `internal/provisioning/service.go`, `internal/access/edr_ingest.go`, `internal/oauth/ssf.go` |
| Webhook signing secrets | `webhook_subscriptions` | Data key, RLS | `internal/webhooks/service.go` |
| Audit stream webhook secrets (written by earlier releases; no longer stored) | `audit_webhook_subscriptions` | RLS | `internal/audit/stream.go` |
| Remote access broker passwords, AI provider keys | `guacamole_users`, `org_agentic_settings` | Data key, RLS | `internal/access/guacamole_users.go`, `internal/access/agentic_settings.go` |
| Network controller admin password | `system_settings` | Data key | `internal/access/ziti_settings.go` |
| SMS provider credentials | `system_settings` | Read and changed only by an administrator of the default organization; masked on read | `internal/admin/service.go`, `internal/sms` |
| Privileged credentials, SSH CA key | `vault_secrets`, `vault_secret_versions` | Vault key, RLS | `internal/vault/store.go`, `internal/access/ssh_ca.go` |

## L3: confidential

| Data | Table or store | Controls | Source |
|---|---|---|---|
| Profile: name, email, username | `users` | RLS | `internal/identity/service.go` |
| Phone numbers | `mfa_sms`, `mfa_phone_call` | RLS | `internal/identity` |
| External account links and provider profile data | `user_identity_links`, `social_account_links` | RLS | `internal/oauth/social_link.go`, `internal/oauth/social_login.go` |
| Sign-in history, IP address, location, device | `login_history`, `known_devices`, `trusted_browsers`, `sessions` | RLS; sessions are revoked on timeout | `internal/risk/service.go`, `internal/oauth/session_worker.go` |
| Device posture | `device_posture_results`, `agent_posture_results` | RLS; expired device results are deleted | `internal/access/posture.go` |
| Audit events | `audit_events`, `unified_audit_events` | RLS; HMAC hash chain on `audit_events` when `AUDIT_CHAIN_SECRET` is set | `internal/audit/chain.go` |
| Session recordings | files; `guacamole_sessions`, `pam_entry_sessions`, `remote_support_sessions` | Recording key when set; retention sweep and legal holds when a recording store is configured | `internal/access/remote_support_retention.go`, `internal/access/pam_entry_recording.go` |
| Privacy requests | `data_subject_requests` | RLS | `internal/admin/privacy.go` |

## L2 and L1

| Level | Data | Table or store | Controls | Source |
|---|---|---|---|---|
| L2 | Roles, groups, assignments, policies | `roles`, `groups`, `user_roles`, `policies` | RLS | `internal/migrations` |
| L2 | Applications, routes, PAM entries (host, username) | `applications`, `proxy_routes`, `pam_entries` | RLS | `internal/migrations` |
| L1 | WebAuthn public keys | `mfa_webauthn` | RLS | `internal/migrations` |
| L1 | SSH CA public key, SAML service provider certificates | `ssh_ca`, `saml_service_providers` | Administrator changes only | `internal/access/ssh_ca.go`, `internal/oauth/saml_sp.go` |

## Data passed on

| Data | To | Controls | Source |
|---|---|---|---|
| Identity claims | Applications, in OAuth/OIDC tokens and SAML assertions | Signed; SAML assertion encryption per service provider | `internal/oauth/service.go`, `internal/oauth/saml_encrypt.go` |
| User id, email, name and roles in request headers | Upstream applications behind the access proxy | Sent for a signed-in proxy session | `internal/access/service.go` |
| Users and groups | Outbound SCIM targets | Configured per target | `internal/provisioning` |
| Events | Webhooks, SIEM, shared signals receivers | Webhook signature; SIEM transport is operator-configured | `internal/webhooks`, `internal/audit/siem_sinks.go`, `internal/oauth/ssf.go` |
| Diagnostic text | AI model provider, when configured | Masking level `off`, `mask` (default) or `strict` | `internal/agentic/redact.go` |
| Phone number or email, and the message | SMS and mail providers | Operator-configured provider | `internal/sms`, `internal/notifications` |
| First 5 characters of a password's SHA-1 | Breach lookup service, when `PASSWORD_BREACH_CHECK` is on (default on) | The password is not sent | `internal/identity/password_rules.go`, `internal/identity/passwords.go` |

### Every outside service the platform can call

A guarded address is checked when it is called and refused if it points at the
server itself, a cloud metadata address or a platform service
(`internal/common/netutil/outbound.go`).

| Service | Address set by | Source |
|---|---|---|
| Upstream OIDC and social providers, their key sets | Administrator; guarded | `internal/federation/oidcrp`, `internal/oauth/social_login.go` |
| Back-channel logout, shared signals, webhooks | Administrator or application owner; guarded | `internal/oauth/backchannel_logout.go`, `internal/oauth/ssf.go`, `internal/webhooks` |
| LDAP, Entra ID and HR directories | Administrator | `internal/directory` |
| Outbound SCIM targets | Administrator; guarded | `internal/scimclient` |
| SMS providers and webhook, SMTP server | Operator or administrator | `internal/sms`, `internal/email` |
| Push services (APNs, FCM, ntfy) | Fixed, or operator for ntfy | `internal/identity/pushmfa.go`, `internal/notifications/ntfy.go` |
| Password breach lookup, IP geolocation | Fixed default; operator can change the geolocation service | `internal/identity/passwords.go`, `internal/risk/service.go` |
| Bot challenge | Operator | `internal/botgate/turnstile.go` |
| Endpoint detection (EDR) sources, MCP servers | Administrator; guarded | `internal/access/edr`, `internal/access/mcp_gateway.go` |
| Play Integrity | Fixed | `internal/access/play_integrity.go` |
| Cloud just-in-time access | Fixed per cloud | `internal/access/cloud_jit.go` |
| Ticket systems | Administrator | `internal/governance/ticket` |
| SIEM, backup object storage, OpenBao | Operator | `internal/audit/siem_sinks.go`, `internal/backup/storage.go`, `internal/vault/openbao.go` |
| AI model provider | Operator or administrator | `internal/agentic/provider`, `internal/ai` |
| Published applications | Administrator; checked when published | `internal/access/publish_target_pin.go` |

## Logs, caching, retention and export

| Topic | What exists | Source |
|---|---|---|
| Query strings in request logs | Values of sensitive parameter names are redacted | `internal/common/logger/logger.go`, `internal/common/logsafe/redact.go` |
| Request bodies in gateway logs | Sensitive fields are redacted before logging | `internal/gateway/middleware/logging.go` |
| `Cache-Control: no-store` | Service routes under `/api/`; OAuth token and related responses | `internal/common/middleware/security.go`, `internal/oauth/nostore.go` |
| Recording retention | Per organization or default period, swept hourly when a recording store is configured; remote-support and Guacamole recordings under a legal hold are kept | `internal/access/remote_support_retention.go` |
| Expired SAML sessions | Deleted by the session worker | `internal/oauth/session_worker.go`, `internal/oauth/saml_slo.go` |
| Used or expired password reset tokens | Deleted, per organization, when a new reset is requested | `internal/identity/service.go` |
| Expired device-flow codes | Deleted, per organization, when a new device sign-in starts | `internal/oauth/device_flow.go` |
| Delivered outbox events | Deleted only if `OUTBOX_KEEP_FOR_HOURS` is set | `cmd/event-relay/main.go` |
| Data subject export | Gzip JSON file; TOTP seeds and push tokens left out | `internal/admin/privacy.go` |
| Data subject erasure | Anonymizes and disables the user row; deletes sessions, factors, assignments and other listed rows. Audit events are kept | `internal/admin/privacy.go` |
| Other exports | User CSV, audit event export, report files | `internal/identity/service.go`, `internal/audit/service.go`, `internal/audit/reports.go` |
| Database backups | Encrypted when `BACKUP_ENCRYPTION_KEY` is set; local copies pruned by count | `cmd/backup/main.go`, `internal/backup/backup.go` |

## Not covered

- The Controls columns name the main controls found in the code; do not assume one that is not named.
  Treat the database, its replicas and its backups as L4 stores.
- Personal data columns are not encrypted by the application.
- Encryption of database, Redis and file storage volumes is left to the operator.
  Transport encryption to the database and Redis is a setting (`internal/common/config/config.go`).
- Audit retention policies and privacy retention policies can be recorded in the console
  (`internal/admin/audit_archival.go`, `internal/admin/privacy.go`), but no job purges data from them.
- There is no general scheduled purge of sign-in history, audit events or expired tokens; the table above
  lists the deletions that exist.
- Export files written by the services are not encrypted by the application and have no scheduled deletion.
- Tables not listed here have not been classified in this document.
