# Who OpenIDX is for

OpenIDX is self-hosted software for identity, access reviews, privileged access
and zero-trust network access. It is meant for organizations that must keep
identity and access data on infrastructure they control.

!!! warning "Not compliance, not legal advice"

    Installing OpenIDX does not make you compliant with any law or regulation.
    Compliance depends on your processes, your configuration, your suppliers
    and your auditors. This page is not legal advice. Ask your lawyers and your
    compliance team what applies to you.

## Who it may fit

- Organizations that must, or choose to, run identity and access systems
  themselves. The project's [roadmap](https://github.com/mhmtgngr/openidx/blob/main/ROADMAP.md)
  names organizations of 200 to 5,000 people, and the integrators who serve
  them.
- Teams that give employees or vendors access to servers over SSH, RDP or VNC
  and want it approved and recorded.
- Teams that can run Linux, containers or Kubernetes, and PostgreSQL.
- Teams that can accept Beta software and verify it themselves. No feature is
  generally available yet
  ([maturity matrix](https://github.com/mhmtgngr/openidx#feature-maturity)).

## KVKK and BDDK

This section quotes only a few points, with their sources. It is not a complete
list of duties, and it may be out of date.

**KVKK, the Turkish Personal Data Protection Law No. 6698**
([official English text](https://www.kvkk.gov.tr/Icerik/6649/Personal-Data-Protection-Law)):

- Article 9 sets conditions for transferring personal data abroad. It was
  amended in 2024
  ([the Authority's announcement, in Turkish](https://www.kvkk.gov.tr/Icerik/7834/6698-Sayili-Kisisel-Verilerin-Korunmasi-Kanununda-Yapilan-Degisiklikler-Hakkinda-Kamuoyu-Duyurusu)).
- Article 12 requires a data controller to take technical and organisational
  measures for data security.

**BDDK, Regulation on Information Systems and Electronic Banking Services of
Banks**, Official Gazette 31069 of 15 March 2020
([BDDK's English translation](https://www.bddk.org.tr/Mevzuat/DokumanGetir/1063),
[Turkish text](https://mevzuat.gov.tr/anasayfa/MevzuatFihristDetayIframe?MevzuatNo=34360&MevzuatTertip=5&MevzuatTur=7)).
The translation we read states 20 June 2020 as its last amendment date. Check
the current Turkish text.

- Article 25: banks are essentially required to host primary and secondary
  systems in Turkey. Backups of primary systems count as secondary systems.
  Systems of external service and cloud providers used for these are included.
- Article 11(7): accounts with privileged powers need, at least, additional
  controls with identity verification, use only when needed, and logs that are
  kept and reviewed.
- Article 13(3): certain logs, among them changes to access rights and
  unauthorized access attempts, are kept for at least five years.
- Article 13(6): techniques are used to prevent and detect damage to the
  integrity of logs.

The regulation contains much more than this. Some of it may not be met by
OpenIDX at all.

## What the product does that matters here

Each item below is Beta. Read the limits with it.

### Data stays in your install

OpenIDX runs on your machines. Its data is in your PostgreSQL and Redis,
optionally in your Elasticsearch, and recordings are on your disk or in the S3
storage you name. There is no hosted service run by the project. Each
organization in one install is separated by PostgreSQL row-level security
([tenancy boundary](https://github.com/mhmtgngr/openidx/blob/main/docs/SECURITY-TENANCY.md)).

Some settings send data outside. Where that data goes is your choice and your
responsibility.

| Function | Setting | Default | What leaves |
|---|---|---|---|
| Breached password check | `PASSWORD_BREACH_CHECK` | on | The first five characters of the password's SHA-1 hash, to `api.pwnedpasswords.com` |
| Email | `SMTP_HOST` | empty, off | Messages and addresses |
| SMS codes | SMS settings in the console | provider you choose | Phone numbers and codes |
| Location lookup | `GEOIP_SERVICE_URL` | empty, off | IP addresses |
| SIEM forwarding | `AUDIT_SIEM_ENABLED` | `false` | Audit events |
| AI features | `AI_ENABLED`, and the assistant's model settings in the console | off, no model | What the AI provider you set receives |
| Recording storage in S3 | `RECORDINGS_S3_ENDPOINT` | empty | Remote support recordings |
| Backup copies | `BACKUP_S3_BUCKET` | empty | Database dumps |

Webhooks, push notifications, directory sync, outbound SCIM and other
integrations also send data when you configure them. This table is not a
network audit. Restrict outbound traffic at your firewall and check.

### The audit trail

Sign-ins, administration, governance and most privileged access events go to the
`audit_events` table.
Events from the access proxy, the overlay and the kill switch also go to a
second table, `unified_audit_events`. Both are in your PostgreSQL and both are
shown in the console. They are two stores with the same protection.

- Each table is chained with HMAC per organization when
  `AUDIT_CHAIN_SECRET` is set. Production mode requires it. Check the chain
  with `GET /api/v1/audit/chain/verify`, which covers both. Events are sealed on a sweep
  (`AUDIT_CHAIN_INTERVAL`, default one minute), so the newest ones are not yet
  covered. The chain detects changes. It does not prevent them, and someone
  with full write access to the database is only covered when a SIEM holds a copy:
  see [What is detected](../reference/audit.md#what-is-detected).
- SIEM forwarding (`AUDIT_SIEM_ENABLED`, `AUDIT_SIEM_ENDPOINT`,
  `AUDIT_SIEM_FORMAT`) sends the events of both tables, and the signed
  heads of their chains.

### One kill switch

An administrator can cut one person's access with one call:
`POST /api/v1/access/users/{id}/kill-switch`. It revokes sessions and tokens,
API keys, vault checkouts and grants, ends privileged sessions and removes
overlay access. `disable_user` also disables the account, and
`quarantine_devices` takes the overlay access of the person's devices. Without
`disable_user`, the account can sign in again.

Each step is best effort. The response lists warnings and connections it could
not reach. Read it. It is tested in CI, and no drill on a live install has been
recorded.

### Recorded privileged sessions

Sessions brokered through Guacamole can be recorded. The broker needs
`GUACAMOLE_RECORDING_PATH`. An entry sets `record_session`, and the PAM policy
setting `record_internal`, on by default, records internal users' sessions on
every entry. External (vendor) users are always recorded. The browser SSH
terminal and SSH certificates record nothing, so recorded entries refuse them.
See [Privileged access](privileged-access.md).

A recording is plain on disk until its session has ended and the hourly sweep
has sealed it with `RECORDINGS_ENCRYPTION_KEY`. The Helm chart and
`scripts/lite-up.sh` generate that key; on another install, set it yourself.
Without it, recordings stay unencrypted and the access service says so in its
log. Keep a copy of the key: without it the recordings cannot be played.

A full brokered session to a target has not been run in CI or recorded by the
project. Test recording and playback before you rely on them.

### Retention

| What | Setting | Behaviour |
|---|---|---|
| Recordings, default | `RECORDINGS_DEFAULT_RETENTION_DAYS` | Used when the organization has no rule. Unset means 90 days where remote support has a recording store, and no limit elsewhere |
| Recordings, per organization | `PUT /api/v1/access/recording-retention-policy`, field `retention_days` | `0` keeps them without limit |
| Legal hold on a session | `POST /api/v1/access/guacamole/sessions/{id}/legal-hold` | A held recording is not removed |
| Audit events | none | We found nothing that deletes them automatically. Audit retention rules can be saved under the console's audit archival settings, and we found nothing that applies them |
| Database backups | `BACKUP_RETENTION_COUNT` | Dumps kept, default 7 |

If you must keep logs for a set period, plan the storage, the backups and the
deletion yourself. Set the recording period you need explicitly.

### Other points

- Console in Turkish and English.
- Access requests, approvals, review campaigns and segregation of duties
  checks ([Governance](governance.md)).
- Compliance reports for SOC 2, ISO 27001 and GDPR, computed from the
  product's data. There is no KVKK or BDDK report. Mappings for them are on the
  [roadmap](https://github.com/mhmtgngr/openidx/blob/main/ROADMAP.md).

## Who it does not fit

Choose something else if any of these is true.

- You need a product with an independent penetration test or a certification.
  OpenIDX has neither
  ([pentest scope](https://github.com/mhmtgngr/openidx/blob/main/docs/security/pentest-scope.md)).
- You need a supplier with a contract, a service level or on-call support.
  There is none ([support policy](https://github.com/mhmtgngr/openidx/blob/main/SUPPORT.md)).
- Your risk rules do not allow a project with one maintainer.
- You want a hosted service. You have to run OpenIDX yourself.
- You need proven high availability or several regions.
- You need FedRAMP or FIPS 140-3.
- You need session access to the Kubernetes API or to database protocols.
- You need ready connectors to many SaaS applications for provisioning.
- Nobody in your organization can operate, upgrade and restore it.

See the [comparison](comparison.md) for alternatives.
