# Logging inventory

For an ASVS 5.0 level 2 review (16.1.1, 16.2.2, 16.2.3, 16.3.3). It describes what the code and the shipped configuration do. A deployment can change any of it.

## Log layers

| Layer | Content and format | Destination | Readers | Source |
|---|---|---|---|---|
| Service logs | zap. JSON with an ISO 8601 `timestamp` when `APP_ENV` is `production` or `prod`, console text otherwise. Level from `LOG_LEVEL` / `log_level` (default `info`) | Process output (container log) | Whoever can read host or cluster logs | `internal/common/logger/logger.go`, `internal/common/config/config.go` |
| Request log | One line per request: status, method, path, redacted query, client IP, user agent, latency, body size; request ID, user ID and trace ID when present. No bodies | Same as service logs | Same | `internal/common/logger/logger.go`; mounted by the identity, oauth, access, admin-api, audit, governance, provisioning and gateway services (`cmd/*/main.go`) |
| Audit events | Table `audit_events`: time, organization, actor and type, actor IP, event type, category, action, outcome, target, resource, session ID, request ID, JSON details. Not every writer fills every column | PostgreSQL; copy in the Elasticsearch `audit_events` index when Elasticsearch is configured | Audit API and console | `internal/audit/service.go`, `internal/migrations/sql.go` |
| Unified audit | Table `unified_audit_events`: source, event type, route, user, actor IP, JSON details, time. Proxy and OIDC access decisions, step-up decisions, agent lifecycle, MCP calls, imported Ziti and Guacamole events (sync every 5 minutes) | PostgreSQL | Access API `/audit/unified` | `internal/access/unified_audit.go`, `internal/appaccess/decision_audit.go`, `cmd/access-service/main.go` |
| Admin audit log | Table `admin_audit_log`: actor, action, target, before and after state, IP, user agent, request ID. Written by a few admin actions (for example self-heal controls), not by all | PostgreSQL | Admin API | `internal/admin/admin_audit.go`, `cmd/admin-api/main.go` |
| Edge nginx (production Compose) | Access lines in the `main` format: client address, request path without the query string, status, bytes, Referer without query, user agent, X-Forwarded-For, timings; error log | Console and application-host server blocks write files inside the edge container (`openidx-access.log`, `apps-access.log` and matching error logs) | Whoever can access the container | `deployments/docker/nginx/nginx.conf`, `site.conf.template`, `apps.conf.template` |
| Lite console nginx | Access lines without query strings | `/var/log/nginx/access.log` in the container | Same | `deployments/docker/nginx/admin-console.lite.conf` |
| Guacamole and guacd | The products' own logs; the repository sets no format or level. Guacamole also keeps connection history in its database, which the unified audit sync imports | Container log; Guacamole database | Host operators; Guacamole administrators | `deployments/docker/docker-compose.prod.yml`, `internal/access/unified_audit.go` |
| PostgreSQL | Server defaults; the Compose files set no logging parameters. `docs/SECURITY-HARDENING.md` recommends `log_statement = 'ddl'` | Container log | Host operators | `deployments/docker/docker-compose.prod.yml` |
| Session recordings | guacd RDP and SSH recordings and transcripts; remote-support browser recordings | Recording directory (`GUACAMOLE_RECORDING_PATH`); remote support can use S3 or a local directory | See below | `internal/access/guac_recording_sealer.go`, `remote_support_recording.go` |
| Vendor web journal (`vendor_web_sessions`, `vendor_web_requests`) | External users only: time, method, path without query, status, application and client address of each request the built-in proxy carried. At most 1000 requests per session. Hourly sweep by `VENDOR_WEB_JOURNAL_RETENTION_DAYS` (90; 0 keeps them) | PostgreSQL | The vendor user's sponsor and administrators, for live sessions (Access Requests) | `internal/access/vendor_web_journal.go`, `vendor_web_sessions.go` |
| Traces | OpenTelemetry traces, linked to logs by trace ID | OTLP endpoint (Jaeger in Compose) | Jaeger users | `deployments/docker/docker-compose.prod.yml`, `docker-compose.lite.yml` |
| Central log store (optional) | Promtail ships Docker container logs to Loki; files inside containers are not in its scrape configuration | Loki | Whoever can query Loki | `deployments/docker/promtail/promtail-config.yml`, `docker-compose.lite.yml` (`observability` profile), `docker-compose.infra.yml` |

The Helm chart ships no log collector. Container logs follow the cluster's own handling (`deployments/kubernetes/helm/openidx/templates`).

## Security events recorded

| Area | Examples of recorded events | Source |
|---|---|---|
| Sign-in | `user.login_succeeded`, `user.login_failed`, `user.login_denied`, `user.reauthentication_failed` | `internal/identity/service.go`, `factor_proof.go` |
| OAuth, SSO, SAML | `login_failed`, `mfa_failed`, passkey, magic-link and QR sign-in, `logout`, consent granted or denied, `oauth_access_denied`, `acr_unmet`, back-channel logout | `internal/oauth/` |
| Credentials and MFA | password changed, reset or set by an administrator; TOTP enrolled or disabled; backup codes generated; MFA bypass | `internal/identity/` |
| Accounts and rights | user, group, role and identity-provider changes; external-account actions | `internal/identity/` |
| Governance | approvals and just-in-time grant expiry | `internal/governance/` |
| Privileged access | credential reveal and injection, launch denied, entry changes, recording downloaded, sealed or purged | `internal/access/` |
| Proxy and device | allow and deny decisions, device revocation, kill switch | `internal/access/`, `internal/appaccess/` |
| Cross-organization access by a platform administrator | recorded as an audit event | `internal/audit/cross_org.go` |

- Audit writes are best-effort in most writers: a failed write is logged as a warning and the request continues (`internal/identity/service.go`, `internal/oauth/saml.go`, `internal/access/service.go`).
- Access-service events go to the audit service over HTTP with the internal service token. The audit service accepts writes only with that token (`internal/audit/ingest_auth.go`).
- Refusals by API role checks appear in the request log with their status code.

## Who can read audit data

| Data | Access | Source |
|---|---|---|
| Audit API: events, reports, export, chain check | `super_admin`, `admin`, `operator`, `auditor`, `compliance_reader`, within their organization | `internal/audit/reader_gate.go`, `service.go` |
| Unified audit API | The same roles; manual sync is for administrators | `internal/access/role_tiers.go`, `service.go` |
| Database tables | Database roles used by the services, and database administrators | `internal/migrations/sql_v53.go` |
| Session recording download | Guacamole and PAM recordings: `admin` or `super_admin`. Remote-support recordings: operator level or above | `internal/access/service.go`, `remote_support_api.go` |

## Integrity (sealing)

- `audit_events` and `unified_audit_events` rows are chained per organization with HMAC-SHA256, one chain per table. The key is `AUDIT_CHAIN_SECRET` (`internal/audit/chain.go`).
- A sealer runs every `AUDIT_CHAIN_INTERVAL` (default 60s) and skips rows younger than 30 seconds. A row is covered only after it is sealed.
- The end of each chain is recorded, signed, in `audit_chain_heads`, where a head can only move forward. The SIEM forwarder sends the heads too (`internal/audit/chain_head.go`).
- `GET /api/v1/audit/chain/verify` checks both chains against their heads, and against a head from the SIEM when given one. It reports sealed and unsealed counts for each.
- What this detects with and without a SIEM is listed in `docs/docs/reference/audit.md`.
- Without the secret the chain does not run. Production configuration validation requires it (`internal/common/config/config.go`).
- Keep the secret away from anyone who can write the audit tables (`.env.example`).
- When a recording key is configured (`RECORDINGS_ENCRYPTION_KEY` or `RECORDINGS_ENCRYPTION_KEYS`), ended guacd recordings are encrypted with AES-256-GCM and their SHA-256 is stored; local remote-support recordings are encrypted as they are written. Without a key they are plaintext (`internal/access/service.go`, `guac_recording_sealer.go`). For S3, the code expects server-side encryption to be set on the storage (`internal/common/config/config.go`).

## Redaction

| Where | What | Source |
|---|---|---|
| Request log query string | Values of sensitive parameter names (passwords, tokens, codes, secrets, keys, SAML messages and others) are replaced | `internal/common/logsafe/redact.go` |
| Logged request values | Control characters removed; length capped at 256 bytes | `internal/common/logsafe/logsafe.go` |
| Request ID from a client | Accepted only if it looks like an identifier | `internal/common/logsafe/logsafe.go` |
| Edge and lite console nginx access lines | Query strings left out | `deployments/docker/nginx/` |

Audit details can contain user names, email addresses and IP addresses. Treat audit data and logs as personal data.

## Retention

| Data | Retention in the shipped code or configuration | Source |
|---|---|---|
| Container logs, production and lite Compose | `json-file`, 10 MB, 3 files, on the services that declare it (all lite services that use the shared block; in production the core services, not for example Guacamole, guacd, Ziti or the observability services) | `deployments/docker/docker-compose.prod.yml`, `docker-compose.lite.yml` |
| Edge nginx log files inside the container | No rotation or volume in the Compose file; the container log limits do not apply to them | `deployments/docker/docker-compose.prod.yml` |
| `audit_events`, `unified_audit_events`, `admin_audit_log` | No automatic deletion | `internal/admin/audit_archival.go` |
| Audit retention policies and archives | Policies can be stored; no job deletes audit rows from them. An administrator can create a gzip JSON archive, written to `/tmp/openidx-archives` in the admin-api container | `internal/admin/audit_archival.go` |
| Elasticsearch, Loki | The repository sets no lifecycle or retention | `internal/audit/service.go`, `docker-compose.lite.yml` |
| Session recordings | Hourly sweep when a recording store is configured. A value set on a remote-support session, else the organization's policy, else `RECORDINGS_DEFAULT_RETENTION_DAYS`, else 90 days; 0 in a policy keeps them. Legal holds are honored for remote-support and Guacamole recordings | `internal/access/remote_support_retention.go` |

## SIEM forwarding and streaming

| Item | Behavior | Source |
|---|---|---|
| SIEM forwarder | Off unless `AUDIT_SIEM_ENABLED=true`. Sends `audit_events` and `unified_audit_events`, as syslog (RFC 5424), CEF or Splunk HEC. At-least-once, with a delivery mark on each row. Also sends signed chain heads. Only HEC carries the event's JSON details | `internal/audit/siem_forwarder.go` |
| Transport | `AUDIT_SIEM_TLS=true` for syslog and CEF; HEC uses the URL's scheme. Set TLS for anything that leaves the host | `.env.example` |
| Stream and webhooks | Audit events can be streamed over WebSocket or delivered to webhook subscriptions | `internal/audit/stream.go` |

## Time source

- Log and audit times come from the clock of the host running the service, or of the database (`NOW()`).
- `audit_events.timestamp` and `unified_audit_events.created_at` are `timestamptz`. Production JSON logs carry the UTC offset.
- The repository does not configure NTP. The operator must keep every host synchronized (for example with chrony or systemd-timesyncd), and should alert on drift.

## Not covered

- No log collector in the Helm chart.
- No hash chain on `admin_audit_log`, service logs, nginx logs, the Elasticsearch copy or audit archives.
- The SIEM forwarder does not send the admin audit log or service logs.
- No automatic retention for audit tables.
- No single redaction step for audit event details.
- Query-string redaction for other proxy configurations in the repository (APISIX, the BrowZer Guacamole proxy, other console images) is not described here.
- No time synchronisation setup or drift monitoring.
