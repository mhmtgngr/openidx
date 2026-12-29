# OpenIDX Production Deployment Guide

A production install of OpenIDX on one Linux host with Docker Compose. The
examples use `openidx.example.com`; put your own name in its place.

## Table of Contents

- [Prerequisites](#prerequisites)
- [Production Quick Start](#production-quick-start)
- [Configuration](#configuration)
- [Deployment Steps](#deployment-steps)
- [SSL Certificate Management](#ssl-certificate-management)
- [Application Hosts](#application-hosts)
- [Service Access](#service-access)
- [Monitoring and Logging](#monitoring-and-logging)
- [Backup and Restore](#backup-and-restore)
- [Troubleshooting](#troubleshooting)

---

## Prerequisites

- **Host**: Linux with 4 or more cores, 8 GB of memory (16 GB recommended) and
  50 GB of disk, plus room for backups.
- **Docker** with the Compose plugin, version 2.24 or later, and `openssl`.
- **Kernel setting for Elasticsearch**: `sysctl -w vm.max_map_count=262144`, and
  the same line in `/etc/sysctl.d/` to keep it after a reboot.
- **DNS**: an A record for `openidx.example.com` that points at the host.
- **Network**: ports 80 and 443 reachable by the people who use it. Nothing else
  needs to be: every other port the install opens is bound to 127.0.0.1.
  On a host with several addresses, set `EDGE_BIND_ADDRESS` in `.env` to publish
  them on one address only.

---

## Production Quick Start

> For a first **local** run of OpenIDX, use the [Quick Start in the
> repository README](../../README.md#quick-start) instead: it needs no domain
> and is not hardened.

```bash
git clone https://github.com/mhmtgngr/openidx.git && cd openidx
./scripts/prod-up.sh --domain openidx.example.com
```

The first run builds the images, so it takes a while. The script

1. writes `deployments/docker/.env` with random secrets, readable by you only;
2. gives the seeded `admin` account a random password and prints it **once**;
3. starts everything and waits until every service is healthy.

Then open `https://openidx.example.com`, sign in as `admin`, and enrol a second
factor under My Security. Administrative changes ask for a second factor
verified in the last 15 minutes; the console prompts for it when it is needed.

Until you bring a certificate the browser warns, because the edge starts with
one from the install's own CA. See [SSL Certificate
Management](#ssl-certificate-management).

Running the script again is safe. It keeps the secrets, the data and the
password, and it is how you apply a change in `.env`.

---

## Configuration

Settings live in `deployments/docker/.env`, the file Compose reads.
`.env.production` is the template and explains each value. After a change run
`./scripts/prod-up.sh`.

**Keep a copy of `.env` somewhere safe.** `ENCRYPTION_KEY` and `VAULT_KEK` in it
decrypt what the database holds; a backup without them is of little use.

### Mail

Optional. Without it nothing that needs mail works: invitations, password
resets and sign-in links.

```bash
SMTP_HOST=smtp.example.net
SMTP_PORT=587
SMTP_USER=postmaster@example.com
SMTP_PASSWORD=<from your provider>
SMTP_FROM=noreply@example.com
```

### Access controls

Every access control but the OPA policy below is enforced from the start. `.env` lists them under
"Access controls". To try one without its effect, set it to `observe` and set
`ENFORCEMENT_OBSERVE_UNTIL` to a date: past that date the services refuse to
start until it is enforced again.

Assignment decides who reaches an application published to the overlay. A route
created under **Proxy Routes** is governed by the roles and groups on the route
instead: with both empty, everyone who can sign in reaches it.

A second check by policy (OPA, `opa/policies`) of who may call the
administration, governance and provisioning APIs observes on a new install: it
logs `OPA would deny request (observe)` and refuses nothing. Read those lines,
then set `OPA_AUTHZ_MODE=enforce` in `.env` and run `./scripts/prod-up.sh`.
Enforcing, those APIs refuse everyone within seconds of OPA going down.

An install made before this default has neither name in its `.env` and does not
ask OPA. To turn it on there, add:

```bash
ENABLE_OPA_AUTHZ=true
OPA_AUTHZ_MODE=observe
```

### Request limits

`RATE_LIMIT_REQUESTS` (600) and `RATE_LIMIT_AUTH_REQUESTS` (20, for sign-in) are
per minute and per client address. An office behind one address shares them;
raise the second if many people sign in at the same time.

### Secrets

`prod-up.sh` calls `scripts/fill-env-secrets.sh`, which replaces every
`CHANGE_THIS` value. To make one by hand use `openssl rand -hex 32`; `VAULT_KEK`
is `openssl rand -base64 32`.

---

## Deployment Steps

`prod-up.sh` runs these. Use them when you need to act on one part. All commands
in this guide run in `deployments/docker`, with

```bash
alias oidx='docker compose -f docker-compose.yml -f docker-compose.prod.yml'
```

| Command | What it does |
|---|---|
| `oidx up -d` | Starts what is stopped and applies changes |
| `oidx ps` | Shows each service and its health |
| `oidx up -d --build` | Builds and starts a new version after `git pull` |
| `oidx down` | Stops everything and keeps the data |

`internal-certgen`, `migrate` and `seed` run on every start and
exit. They leave what is in place alone.

Some parts start only when asked for, with `COMPOSE_PROFILES` in `.env`:

| Profile | Adds |
|---|---|
| `letsencrypt` | A Let's Encrypt certificate and its renewal |
| `monitoring` | Prometheus, Grafana, Jaeger, Alertmanager |
| `ziti` | The OpenZiti overlay and Guacamole. Also set `ZITI_ENABLED=true` |
| `apisix` | The APISIX gateway. The edge does not use it |

> The `ziti`, `apisix` and `monitoring` profiles were not run when this guide was
> last checked (December 2026). Try them outside production first.

---

## SSL Certificate Management

### For browsers

The edge uses the first of these it finds. It looks again every minute, so none
of them needs a restart.

1. **Your certificate**: `fullchain.pem` and `privkey.pem` in
   `deployments/docker/data/tls` (or `OPENIDX_TLS_DIR`).
2. **Let's Encrypt**: `./scripts/prod-up.sh --letsencrypt you@example.com`. The
   name must point at this host and port 80 must be reachable. Try with
   `CERTBOT_STAGING=true` in `.env` first: Let's Encrypt allows five failures an
   hour. Renewal is automatic.
3. **The install's own CA**, which browsers warn about.

```bash
docker logs openidx-nginx-proxy 2>&1 | grep edge-entrypoint   # which one is in use
docker logs openidx-certbot                                   # why Let's Encrypt refused
```

### Between the services

`internal-certgen` creates a CA for this install and certificates for the
services and Redis. The edge verifies the services' certificates, and the
services verify each other's and Redis's. A certificate is renewed when a start
finds less than 30 days left of its 825, and read when a container starts. So
once a year:

```bash
oidx up -d --force-recreate
```

The connections to PostgreSQL are encrypted too, without verifying its
certificate. Those to Elasticsearch, OPA and the console's own container are
plain HTTP on the host's internal Docker network.

---

## Application Hosts

Web applications published through OpenIDX can be served on their own host
names, `<label>.<ACCESS_APPS_DOMAIN>`, next to the console's host. Nothing
changes until the domain is set.

| Value | Where | Meaning |
|---|---|---|
| `ACCESS_APPS_DOMAIN` | `.env` | The wildcard base, for example `apps.example.com`. Set once: the edge serves `*.apps.example.com` and access-service uses it for bare-label publishing. Unset, the edge is as it was before this block. |
| `OPENIDX_APPS_TLS_DIR` | `.env` (optional) | Host directory mounted read-only at `/etc/openidx/apps-tls`. Default `./data/apps-tls`. |
| `OPENIDX_APPS_TLS_CERT` | `.env` (optional) | Container path of the certificate chain. Default `/etc/openidx/apps-tls/fullchain.pem`. |
| `OPENIDX_APPS_TLS_KEY` | `.env` (optional) | Container path of the private key. Default `/etc/openidx/apps-tls/privkey.pem`. |

Compose reads `.env` for these values. The commands in this guide pass no
`--env-file`, so a value kept in any other file is not read and the domain stays
empty without an error. If you keep the values elsewhere, add `--env-file <file>`
to every `docker compose` command.

### What the operator supplies

- **A wildcard DNS record** `*.apps.example.com` pointing at this host.
- **A certificate for `*.apps.example.com`.** The certbot sidecar issues
  certificates over HTTP-01, which cannot issue a wildcard, so the certificate
  comes from you (a wildcard issuer, or a DNS-01 client run outside this stack).
  Put `fullchain.pem` and `privkey.pem` in `OPENIDX_APPS_TLS_DIR`, or point the
  two path values at files the container can read. Renew it yourself and
  restart `nginx-proxy` after each renewal.

### What the edge does

- Requests to `*.apps.example.com` go straight to access-service, as the
  `/access/` block does, with the host name the client asked for, so the
  decision is made on that host.
- The edge sets `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`,
  `X-Forwarded-Host`, `X-Forwarded-Port`, `X-Forwarded-Uri` and
  `X-Forwarded-Method` from the connection it accepted. A client's own
  `X-Org-Slug`, `X-Org-ID`, `Forwarded` and `X-Forwarded-Prefix` are deleted.
- Request bodies up to 1 GB are accepted on application hosts (the console keeps
  10 MB). Streams are not buffered, and WebSocket upgrades are passed on.
- A name outside the wildcard, and the bare domain, get no answer: the connection
  is closed (444) on port 443 and on port 80. Plain HTTP for an application
  host redirects to its HTTPS address. The console's own host names are
  unaffected on both ports.
- The edge refuses no path. For a name an application holds, every path outside
  `/access/.auth/` is the application's, `/health`, `/metrics` and `/api/...`
  included. access-service answers 404 on every path of a name under the apps
  domain that no application holds, unless it is one of OpenIDX's own host names
  (`ACCESS_PROXY_DOMAIN`, `PUBLIC_BASE_URL`, `OAUTH_ISSUER`,
  `APISIX_FORWARD_AUTH_URI`).
- **The client's address** reaches access-service in `X-Forwarded-For`. The
  services believe that header from the install's own network,
  `OPENIDX_NETWORK_SUBNET`, and from nowhere else; `OIDX_TRUSTED_PROXIES` in
  `.env` narrows that. If another proxy stands in front of this edge, every
  client has that proxy's address.

The rendered block is written when the edge starts
(`nginx/apps-entrypoint.prod.sh`, from `nginx/apps.conf.template`). A value that is
not a plain domain or a readable absolute path stops the edge at start with the
reason, the same as a missing certificate for the console.

## Service Access

### Public Endpoints

| Service | URL | Description |
|---------|-----|-------------|
| Admin Console | https://openidx.example.com/ | React admin UI |
| APIs | https://openidx.example.com/api/v1/ | All API endpoints |
| OAuth/OIDC | https://openidx.example.com/oauth/ | OAuth authorization |
| OIDC Discovery | https://openidx.example.com/.well-known/ | OpenID Connect discovery |
| JWKS | https://openidx.example.com/.well-known/jwks.json | Public keys |
| SCIM | https://openidx.example.com/scim/v2/ | User provisioning |

### Internal Services (localhost only)

They speak TLS with a certificate from the install's own CA.

| Service | Port | Description |
|---------|------|-------------|
| Identity Service | 8001 | User management |
| Governance Service | 8002 | Access reviews |
| Provisioning Service | 8003 | SCIM provisioning |
| Audit Service | 8004 | Audit logging |
| Admin API | 8005 | Admin operations |
| OAuth Service | 8006 | OAuth/OIDC provider |
| Access Service | 8007 | Zero Trust access |

---

## Monitoring and Logging

### View Logs

```bash
# All services
docker compose logs -f

# Specific service
docker compose logs -f identity-service
docker compose logs -f nginx-proxy

# Last 100 lines
docker compose logs --tail=100
```

### Health Checks

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
curl https://openidx.example.com/health    # the edge itself
```

### Monitoring Stack (Optional)

Add `monitoring` to `COMPOSE_PROFILES` in `.env` and run `./scripts/prod-up.sh`.
Grafana answers on `http://localhost:3001`.

---

## Backup and Restore

The database is backed up every night at 2 into
`deployments/docker/backups/postgres`, and backups older than seven days are
deleted. Change that with `BACKUP_SCHEDULE` and `BACKUP_RETENTION_DAYS` in `.env`.

> Backups made by a version before this one do not work: the job had no
> `pg_dump` and wrote empty files. Check the size of the ones you have.

The files are on the same host. Copy them elsewhere, together with `.env`:
without its `ENCRYPTION_KEY` and `VAULT_KEK` the secrets in a backup cannot be
read.

```bash
docker exec openidx-backup-scheduler /scripts/backup.sh   # make one now
docker logs openidx-backup-scheduler                      # how the last ones went
```

### Restore

This **replaces the whole database** with the backup's. On a new host, put the
old `.env` in place and run `./scripts/prod-up.sh` first.

```bash
services="identity-service governance-service provisioning-service audit-service admin-api oauth-service access-service"
docker compose -f docker-compose.yml -f docker-compose.prod.yml stop $services
gunzip -c backups/postgres/openidx_backup_YYYYMMDD_HHMMSS.sql.gz |
  docker exec -i openidx-postgres psql -q -U openidx -d postgres -v ON_ERROR_STOP=1
../../scripts/prod-up.sh
```

---

## Troubleshooting

**A service keeps restarting.** With `APP_ENV=production` a service checks its
settings at start and stops on a finding. Its log names the setting:

```bash
docker logs --tail 30 openidx-oauth-service
```

**`Elasticsearch` does not start.** Check `vm.max_map_count` (see
[Prerequisites](#prerequisites)).

**Sign-in or a page answers 429.** The client address used up its request limit.
See [Request limits](#request-limits).

**An administrative change answers `step_up_required`.** The console
asks for the second factor itself, so this is a script or another client. It
needs a token from a sign-in whose second factor is at most 15 minutes old.

**The admin password is lost.** `./scripts/prod-up.sh --reset-admin-password`

**Redis.** The instances accept TLS only:

```bash
docker exec openidx-redis sh -c 'redis-cli --tls --cacert /internal-tls/trust/ca.crt --askpass ping'
```

---

## Production Checklist

- [ ] A certificate browsers trust is in use
- [ ] A second factor is enrolled for every administrator
- [ ] Mail works, if you use it
- [ ] The firewall lets only ports 80 and 443 in
- [ ] `.env` is stored somewhere else too
- [ ] Backups are copied off the host, and one has been restored as a test

---

## Support

For issues and questions:

1. Check service logs: `docker compose logs -f`
2. Review this documentation
3. Check project GitHub issues

---

## Security Considerations

1. **Never commit** `.env` to version control
2. **Rotate secrets** periodically
3. **Keep software updated**: read [Upgrading](../../docs/docs/deployment/upgrading.md), check out the release's tag, then `oidx up -d --build`
4. **Review access logs** regularly: `docker compose logs nginx-proxy`
5. **Enable firewall** and restrict SSH access
6. **Use fail2ban** for brute force protection
7. **Regular backups** with off-site storage
