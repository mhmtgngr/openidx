# Cryptography: key management and inventory

For operators and for reviewers of an ASVS 5.0 level 2 review (11.1.1, 11.1.2).
It describes the code as it is. Paths are relative to the repository root.

Related documents:

- [Secret rotation](../architecture/secret-rotation.md)
- [OpenBao as the vault KEK source](../OPENBAO_KEK.md)
- [SAML](../SAML.md)
- [Disaster recovery](../disaster-recovery.md)
- [Security hardening](../SECURITY-HARDENING.md)

## Key management as implemented

### Policy

The key lifecycle follows the phases of NIST SP 800-57 Part 1. The periods are
what the project recommends; the platform does not enforce them (see Not covered).

| Key | Recommended period of use | Replace at once when |
|---|---|---|
| OAuth/OIDC and EAM signing keys | 1 year | A host or backup holding it is exposed |
| Column, vault and recording encryption keys | 2 years | The process environment is exposed |
| Audit sealing key, backup passphrase | 2 years | A person who knew it leaves |
| Internal TLS certificates | Their validity, above | The private key is exposed |

- A secret or private key is not shared between environments and is not sent by
  mail or chat.
- People get access to a key only if they operate the service that uses it.
- A replaced key is kept only while data or tokens made with it are in use.

### Generation

- Keys made by the Go services use `crypto/rand` (files named in the tables below).
- `scripts/generate-secrets.sh` draws from `/dev/urandom` and writes a `.env` file.
- `scripts/fill-env-secrets.sh` fills the `CHANGE_THIS` values of an env file with `openssl rand`.
- `ENCRYPTION_KEY` must be exactly 32 bytes. With another length the signing key store logs a
  warning and does not encrypt (`internal/signingkeys/store.go`).
- A production start requires `VAULT_KEK` or `VAULT_KEKS`, and `AUDIT_CHAIN_SECRET`
  (`internal/common/config/config.go`, `ValidateProduction`).

### Lifecycle

| Key | Stored | Rotation | Retirement | Source |
|---|---|---|---|---|
| OAuth/OIDC signing key | `oauth_signing_keys`, sealed with `ENCRYPTION_KEY` or the active keyring key | `POST /api/v1/admin/oauth/signing-keys/rotate` (administrator of the default organization). Not scheduled. The OAuth service reloads keys every 5 minutes | Old key verifies for `grace_days` (1 to 365, default 30), then is deleted | `internal/signingkeys/store.go`, `internal/admin/oauth_keys.go`, `internal/oauth/signer.go` |
| Entra external authentication method (EAM) signing key and certificate | `eam_signing_keys`, private key sealed by `secretcrypt` | `POST /api/v1/oauth/eam/keys/rotate` (administrator of the default organization). The new key is published 48 hours before it signs | Stays published until its certificate expires (2 years) | `internal/oauth/eam_keys.go` |
| SAML IdP certificate | Not stored. Self-signed at run time over the OAuth signing key, cached in memory | Follows the signing key. Serial and dates can differ between processes and restarts | Validity 10 years | `internal/oauth/saml_signing.go` |
| SAML service provider certificates | Database, public part only, supplied by the service provider | Management API or metadata import | Replaced by the new value | `internal/oauth/saml_sp.go`, [SAML](../SAML.md) |
| Column encryption key (data encryption) | Process environment | Keyring: `ENCRYPTION_KEYS` and `ENCRYPTION_ACTIVE_KEK_ID`, then `cmd/rekey` | Drop the old id after `cmd/rekey`. `ENCRYPTION_KEY` itself must still be set | `internal/common/secretcrypt/secretcrypt.go`, `cmd/rekey`, [Secret rotation](../architecture/secret-rotation.md) |
| Vault key-encryption key (KEK) | Environment, or OpenBao KV v2 read at startup | Add an id to `VAULT_KEKS`, set `VAULT_ACTIVE_KEK_ID`, restart | Old ids stay in the ring while secret versions use them. `cmd/rekey` does not re-seal vault data | `internal/vault/crypto.go`, `internal/vault/config.go`, [OpenBao](../OPENBAO_KEK.md) |
| Recording key | Service configuration | `recordings_encryption_keys` and `recordings_encryption_active_key_id` | Remove an old key once every recording under it has been purged | `internal/access/recording_crypto.go` |
| Audit sealing key | `AUDIT_CHAIN_SECRET`, environment | No rotation procedure (see Not covered) | None | `internal/audit/chain.go`, `internal/audit/logger.go` |
| Backup passphrase | `BACKUP_ENCRYPTION_KEY`, environment of the backup tool | Change the value; keep the old one for as long as old backups are needed | With the backups it protects | `internal/backup/backup.go`, `cmd/backup/main.go` |
| SSH certificate authority, one per organization | Credential vault | No rotation route. `init` returns the existing key | None | `internal/access/ssh_ca.go` |

Notes:

- The recording key has a single-key form, `RECORDINGS_ENCRYPTION_KEY`, with an environment
  binding in `internal/common/config/config.go`. The multi-key settings are configuration keys.
- With OpenBao configured, a failed read stops startup; there is no fallback to environment keys.
  OpenBao is a source for the vault KEK only.
- Without `VAULT_KEK` or `VAULT_KEKS` (outside production) the vault uses `ENCRYPTION_KEY`.

### Certificates for internal connections

| Install | What is made | Algorithm and lifetime | Renewal | Source |
|---|---|---|---|---|
| Production compose: internal CA | CA key in a volume that only the certificate job mounts | ECDSA P-256, 3650 days | Re-made on `up` when under 30 days remain | `deployments/docker/internal-certgen.sh` |
| Production compose: service, Redis, edge certificates | Signed by that CA. The edge certificate is for first start | ECDSA P-256, 825 days | Re-issued on `up` when under 30 days remain or names change; recreate containers | same |
| Production compose: PostgreSQL | Self-signed server certificate | OpenSSL default key, 3650 days | Kept while the key file exists; remove it to re-make | `deployments/docker/pg-certgen.sh` |
| Helm chart, when no certificate is supplied | CA and service and datastore certificates | Helm `genCA` / `genSignedCert`, 3650 days | Delete the Secrets, `helm upgrade`, restart pods | `deployments/kubernetes/helm/openidx/templates/internal-tls.yaml` |
| Published-domain certificate, self-signed | Made by the access service | ECDSA P-256, 1 year | A new one is made when the domain is changed; an operator can upload their own | `internal/access/browzer_config.go`, `internal/access/platform_certs.go` |

## Cryptographic inventory

### Signatures and TLS

| Purpose | Algorithm, key size | Key | Source |
|---|---|---|---|
| Access, ID and logout tokens | RS256, RSA 2048 | OAuth signing key | `internal/signingkeys/store.go`, `internal/oauth/access_token.go`, `internal/oauth/backchannel_logout.go` |
| Verification of the platform's own tokens | RS256 only | Published key set | `internal/common/middleware/middleware.go`, `internal/common/jwksverify/jwksverify.go` |
| Verification of external identity provider tokens | RS256, RS384, RS512 | Provider's published keys | `internal/federation/oidcrp/verify.go` |
| SAML signatures made | RSA-SHA256, RSA 2048 | OAuth signing key | `internal/oauth/saml_signing.go` |
| SAML signatures accepted | RSA-SHA256, SHA384, SHA512; SHA-1 signatures and digests only if `SAML_ALLOW_SHA1=true` | Service provider certificate | `internal/oauth/saml_signing.go` |
| EAM ID token | RS256, RSA 2048 | EAM signing key | `internal/oauth/eam.go`, `internal/oauth/eam_keys.go` |
| SSH user certificates | Ed25519; default 10 minutes, at most 60 | SSH CA in the vault | `internal/access/ssh_ca.go` |
| APNs provider token | ES256 | Operator-supplied `.p8` file | `internal/identity/pushmfa_providers.go` |
| Agent device key | ECDSA P-256 | On the endpoint | `agent/internal/devicekey/file_key.go` |
| Off-box backup manifest | SSH signature (`ssh-keygen -Y sign`) | `OIDX_BACKUP_SIGNING_KEY` on the server | `deployments/scripts/pg-backup.sh` |
| TLS | TLS 1.2 minimum in Go; 1.2 and 1.3 at the edge | Certificates above, or the operator's | `internal/common/tlsutil/tlsutil.go`, `deployments/docker/nginx/`, `deployments/apisix-edge/config.yaml` |

### Encryption at rest and in messages

| Purpose | Algorithm, key size | Key | Source |
|---|---|---|---|
| Sealed database columns, including OAuth and EAM private keys, identity provider client secrets, TOTP secrets and hardware token secrets | AES-256-GCM, random 96-bit nonce | `ENCRYPTION_KEY` / `ENCRYPTION_KEYS` | `internal/common/secretcrypt/secretcrypt.go`, `internal/signingkeys/store.go`, `internal/identity/hardware_token.go` |
| Credential vault | HKDF-SHA256 per secret version, then AES-256-GCM | Vault KEK | `internal/vault/crypto.go` |
| Session recordings (optional) | HKDF-SHA256 per session, then AES-256-GCM per frame | Recording key | `internal/access/recording_crypto.go`, `internal/access/guac_recording_sealer.go` |
| Database backup from `cmd/backup` (optional) | scrypt (N=32768, r=8, p=1), then AES-256-GCM. Older backups with a SHA-256 derived key still decrypt | `BACKUP_ENCRYPTION_KEY` | `internal/backup/backup.go` |
| Off-box copy of a backup | `age` public-key encryption | Recipients file; identity kept by the operator | `deployments/scripts/pg-backup.sh`, `deployments/scripts/README.md` |
| SAML assertion encryption (per service provider) | AES-256-GCM content key, wrapped with RSA-OAEP (SHA-1) | Service provider certificate | `internal/oauth/saml_encrypt.go` |
| WebSocket ticket held in Redis | AES-GCM, key derived from the ticket | Per ticket, 30 seconds | `internal/wsticket/wsticket.go` |

### Hashes and MACs

| Purpose | Algorithm | Key or parameters | Source |
|---|---|---|---|
| User passwords | Argon2id (19 MiB, 2 iterations, 32-byte output, 16-byte salt). bcrypt hashes are upgraded at a successful verify | Per-password salt | `internal/common/pwhash/pwhash.go` |
| Recovery, bypass and similar one-time codes | bcrypt, cost 12 | Per-hash salt | `internal/identity/phone_call_mfa.go`, `internal/identity/mfa_bypass.go`, `internal/identity/service.go` |
| API keys; device agent, client registration and device-flow tokens | SHA-256 | None | `internal/apikeys/service.go`, `internal/access/agent_api.go`, `internal/oauth/dcr.go`, `internal/oauth/device_flow.go` |
| Audit chain | HMAC-SHA256, one chain per organization | `AUDIT_CHAIN_SECRET` | `internal/audit/chain.go` |
| Pairwise subject identifiers (optional) | HMAC-SHA256 | `ENCRYPTION_KEY` | `internal/oauth/pairwise_subject.go` |
| Webhook signatures | HMAC-SHA256 | Per-webhook secret | `internal/webhooks/service.go` |
| Push topic names | HMAC-SHA256 | Topic secret | `internal/notifications/ntfy.go` |

The password rule is separate from hashing: a minimum length (12 by default, set in the console,
never below 8), a list of common passwords, a check against the username, the email address and the
product name, and an optional check against known breaches (`PASSWORD_BREACH_CHECK`). There is no
character-class rule (`internal/identity/password_rules.go`).

Sign-out: `GET /oauth/logout` from a signed-in browser asks for confirmation, unless the request
carries an ID token of that person or a bearer token (`internal/oauth/logout_confirm.go`).

## SHA-1 and MD5 uses fixed by a protocol

| Use | Why it is there | Source |
|---|---|---|
| TOTP and HOTP (HMAC-SHA1) | RFC 6238 / RFC 4226 parameters given to enrolled authenticators | `internal/identity/service.go`, `internal/identity/hardware_token.go` |
| TURN credentials (HMAC-SHA1 of `turn_static_secret`; valid 2 hours unless `turn_credential_ttl_seconds` is set) | The TURN server's shared-secret scheme | `internal/access/turn_credentials.go` |
| Have I Been Pwned range query (SHA-1; 5 hex characters are sent) | The service's API | `internal/identity/passwords.go` |
| `x5t` certificate thumbprint in the EAM key set | Defined as SHA-1 by RFC 7517 | `internal/oauth/eam.go` |
| RSA-OAEP with SHA-1 for SAML assertion key transport | Fixed by `rsa-oaep-mgf1p` | `internal/oauth/saml_encrypt.go` |
| RSA-SHA1 SAML signatures, off by default | Older service providers; `SAML_ALLOW_SHA1` | `internal/oauth/saml_signing.go` |
| PostgreSQL MD5 password authentication in the database proxy | The upstream server's authentication method | `internal/access/dbproxy/upstream.go` |

## Replacing an algorithm

| Algorithm | What would have to change |
|---|---|
| RS256 / RSA 2048 | Key generation and PEM format (`internal/signingkeys`), the published key set and discovery (`internal/oauth`), every RS256 pin in verifiers, SAML certificates and service provider registrations, the EAM keys (Entra decides what it accepts), and relying parties |
| AES-256-GCM in columns | A new value tag beside `encv1:` / `encv2:`, then `cmd/rekey` |
| Vault and recording formats | A new derivation label (`openidx-vault-v1`, `openidx-recording-v1`) and a way to tell old data from new; there is no re-seal tool |
| Argon2id | A new format branch in `pwhash.Verify`; hashes are upgraded at sign-in |
| HMAC-SHA256 audit chain | The stored hash carries no algorithm or key identifier; a marker or a new chain would be needed |
| Backup format | A new header beside the current one in `internal/backup/backup.go` |
| SHA-1 protocol uses | Depends on the other side: authenticator apps, the TURN server, the HIBP API, Entra, SAML service providers, PostgreSQL |

## Not covered

- No cryptoperiods are enforced and no signing or encryption key is rotated on a schedule by the
  platform. [Security hardening](../SECURITY-HARDENING.md) gives a recommendation for signing keys.
- No HSM or cloud KMS integration for the keys above. OpenBao supplies the vault KEK only.
- No key identifier or rotation procedure for `AUDIT_CHAIN_SECRET`.
- No tool re-seals vault data or recordings under a new key.
- No rotation route for the SSH certificate authority.
- `scripts/backup-postgres.sh` and the local dumps of `deployments/scripts/pg-backup.sh` are not
  encrypted by those scripts.
- No post-quantum migration plan.
- The PKI of the OpenZiti controller, and keys held by external providers, are not inventoried here.
- Ordinary shared secrets (database, Redis, gateway and service tokens) are not listed; see
  [Secret rotation](../architecture/secret-rotation.md).
