# Kubernetes Deployment (Helm)

Deploy OpenIDX to Kubernetes using the Helm chart.

## Prerequisites

- Kubernetes 1.27+
- Helm 3.12+
- `kubectl` configured for your cluster
- Ingress controller (nginx recommended)
- cert-manager (for TLS)

## Quick start

A production install on one cluster, with everything on one name and the
bundled PostgreSQL, Redis and Elasticsearch. It needs about 6 GiB of memory, an
[ingress-nginx](https://kubernetes.github.io/ingress-nginx/) controller, a DNS
name that points at it, and a certificate for that name in a Secret
(`openidx-tls` below; cert-manager can make it).

```bash
cat > my-values.yaml <<EOF
secrets:
  postgresPassword: "$(openssl rand -hex 24)"
  redisPassword: "$(openssl rand -hex 24)"
  encryptionKey: "$(openssl rand -hex 16)"
config:
  oauthIssuer: https://openidx.example.com
  trustedProxies: "<pod network CIDR>"   # the ingress controller's pods are in it
ingress:
  hosts:
    - host: openidx.example.com
  tls:
    - secretName: openidx-tls
      hosts: [openidx.example.com]
adminConsole:
  ingress:
    enabled: true
    hosts:
      - host: openidx.example.com
        paths:
          - path: /
            pathType: Prefix
    tls:
      - secretName: openidx-tls
        hosts: [openidx.example.com]
EOF

helm install openidx deployments/kubernetes/helm/openidx \
  --namespace openidx --create-namespace \
  -f deployments/kubernetes/helm/openidx/values-small.yaml -f my-values.yaml
```

The services restart a few times until the migrations are done, then the pods
become ready. Read the administrator's password and sign in as `admin` at your
name:

```bash
kubectl -n openidx get secret openidx-initial-admin -o jsonpath='{.data.password}' | base64 -d
```

Then:

1. Under **My Security**, enrol a second factor, sign out and sign in again.
   Administrative changes need one verified in the last 15 minutes.
2. Change the password and delete the `openidx-initial-admin` Secret.
3. Back up the `openidx-generated-keys` Secret together with the database.
   Its `VAULT_KEK` seals the credentials in the vault; without it they cannot be
   read. `helm uninstall` leaves the Secret in place. Keep `my-values.yaml` as
   safe: it holds the encryption key.

CI installs the chart this way on every chart change and signs in
(`scripts/kind-signin.sh`). For managed datastores, redundancy and an external
secret store, start from `values-prod.yaml` instead.

## Install

Each tagged release publishes the chart to GHCR as a cosign-signed OCI
artifact (chart version = release version — pick one from the
[releases page](https://github.com/mhmtgngr/openidx/releases); signature
verification is in
[RELEASING.md](https://github.com/mhmtgngr/openidx/blob/main/docs/RELEASING.md)):

```bash
helm install openidx oci://ghcr.io/mhmtgngr/openidx/charts/openidx \
  --version <X.Y.Z> \
  --namespace openidx \
  --create-namespace \
  -f values-production.yaml
```

Or install from a repository checkout:

```bash
# Add dependency charts
helm dependency update deployments/kubernetes/helm/openidx

helm install openidx deployments/kubernetes/helm/openidx \
  --namespace openidx \
  --create-namespace \
  -f values-production.yaml
```

`values-production.yaml` is your install's own file; [Configuration](#configuration)
shows what goes in it. The chart refuses to render without the secrets and
the issuer it names.

The install itself bootstraps the platform: a post-install/pre-upgrade
hook Job runs the database migrations (`helm install` waits for it to
complete — if the install errors, inspect it with
`kubectl -n openidx logs job/openidx-migrate`), and the chart deploys
OPA with the policy it ships, or with the ConfigMap `opa.policyConfigMap`
names. The services consult it when `config.opaAuthz` is `observe` or
`enforce`; a fresh install observes, and an upgrade keeps its setting. See
[Configuration](configuration.md#opa).

## Configuration

### Required values

The chart refuses to render until these are set:

- `secrets.postgresPassword`, `secrets.redisPassword` and
  `secrets.encryptionKey`, while the bundled PostgreSQL and Redis are on;
- `config.oauthIssuer`: the public URL of this install's OAuth service, on a
  domain you own, for example `https://auth.example.com`. It is the `iss` of
  every token and the base of the discovery document. Browsers, phones and
  emailed links are sent to it: the access proxy's sign-in page posts
  credentials there, and magic links and push-MFA enrollment point there. It
  has no default. Up to v1.38.0 it defaulted to a domain this project does not
  own, and the chart now refuses any value that names it.

Set them with `--set` flags or a values file:

```bash
helm install openidx deployments/kubernetes/helm/openidx \
  --namespace openidx \
  --create-namespace \
  --set secrets.postgresPassword="$(openssl rand -base64 32)" \
  --set secrets.redisPassword="$(openssl rand -base64 32)" \
  --set secrets.encryptionKey="$(openssl rand -base64 24)" \
  --set config.oauthIssuer="https://auth.example.com"
```

The ingress hosts default to empty, which Kubernetes reads as any host name,
served without TLS. Set `ingress.hosts` and `adminConsole.ingress.hosts` to
your own names, with a `tls` entry for each, as below. The first API host is
also the access proxy's host for vendor-access links unless
`config.accessProxyDomain` is set; with no host, those links are refused.

Applications published through the overlay are reached at their own names
under an apps domain. Set `ingress.appHosts.enabled: true`, `domain` (the bare
domain, for example `apps.example.com`; the rule is `*.apps.example.com`) and
`tlsSecretName` (a Secret holding a certificate for that wildcard, which needs a
DNS-01 issuer). The rule goes to the access service and nowhere else; a name
outside the domain is not routed by it. The access service receives the domain
as `ACCESS_APPS_DOMAIN`, so an application published by name with no host of its
own gets `<name>.<domain>`. Sign-in needs no trust setting: the return address
takes its scheme from the application's route. It is still recommended to set
`config.trustedProxies` to the ingress controller's pod addresses and apply it
with `helm upgrade`: without it the application is told
`X-Forwarded-Proto: http`, and the per-address limits see the controller's
address for every client. The chart
also requires
`accessService.ziti.identitySecret`, the Secret holding the overlay identity, so
the proxy's identity survives a restart. The rule removes the `X-Org-Slug` and
`X-Org-ID` headers a client sends, so a client's organization header does not
reach the access service. On a name an enabled route serves, the access service
forwards every path outside `/access/.auth/` to the application; its own
management API, `/downloads`, `/mcp` and health probes are not answered there. On
a name under the domain that no enabled route serves, the access service answers
404 on every path, so none of its own endpoints is reachable there. The rule
itself refuses no path: an application's `/metrics` and `/health` are the
application's. Its annotations allow 1 GB uploads and 15-minute idle timeouts;
change them under `ingress.appHosts.annotations`. It has an upstream of its own,
so application requests are balanced across the access-service replicas; that
is not yet measured on a controller.

Application hosts need the organization's default-org fallback. The access
service takes an application host's organization from the host's route, but
signing in does not yet work on the OAuth side with the fallback off: the token
exchange names no organization, and the `access-proxy` OAuth client belongs to
one. So the chart refuses `ingress.appHosts.enabled` unless
`config.defaultOrgFallback` is `true`. Set it only on a single-tenant install; a
multi-tenant install (the production values file keeps the fallback off) cannot
use application hosts yet.

The controller needs snippet annotations enabled (`allow-snippet-annotations`),
as the origin-verify check already does. ingress-nginx 1.12 and later also need
its `annotations-risk-level` set to `Critical`, because the snippet is rated
Critical; this is not verified on a live controller. The default is off, and
with it off the chart renders what it did before.

Or create a `values-production.yaml`:

```yaml
secrets:
  postgresPassword: "your-postgres-password"
  redisPassword: "your-redis-password"
  encryptionKey: "..."   # exactly 32 bytes: openssl rand -hex 16

config:
  oauthIssuer: "https://auth.example.com"

ingress:
  hosts:
    - host: api.example.com
    - host: auth.example.com   # the issuer
  tls:
    - secretName: api-tls
      hosts:
        - api.example.com
        - auth.example.com

adminConsole:
  ingress:
    enabled: true
    hosts:
      - host: admin.example.com
        paths:
          - path: /
            pathType: Prefix
    tls:
      - secretName: admin-tls
        hosts:
          - admin.example.com
```

Replace `example.com` with your own domain. The console calls the API on the
address it is served from, so the chart routes the API on the console's hosts
too. People open the console at `config.consoleUrl`, by default the first
console host. The sign-in page is there, passkeys are bound to that name, and
the first install registers it as the console's return address.

### What a production service requires

`global.environment` is `production` unless you change it, and a production
service refuses to start with an unsafe setting. The chart meets the
requirements by itself:

| Requirement | What the chart does | To bring your own |
|---|---|---|
| TLS between the services | makes a CA and a certificate on the first install, valid for ten years | `serviceTLS.certSecret`, `serviceTLS.caSecret` for mTLS |
| TLS to PostgreSQL and Redis | the bundled ones serve it with a certificate the chart makes | `database.sslMode`, and `REDIS_URL` as `rediss://`, for external ones |
| A password on Elasticsearch | generates one; HTTP inside the cluster | `secrets.elasticsearchPassword`, or the external store |
| Session, audit-chain and vault keys | generates them into `<release>-generated-keys` | `secrets.accessSessionSecret`, `auditChainSecret`, `vaultKek` |
| Enforced controls | step-up, bot gate, device trust and PAM over the overlay are enforced | `observe` with `config.enforcementObserveUntil`, at most 30 days ahead |

Under Argo CD or Flux the chart is rendered without a cluster, so every render
would generate new values. Set the keys in the table, `serviceTLS.certSecret`,
`secrets.internalServiceToken` and the role passwords there, and use external
datastores.

To renew the certificates the chart made, delete the `<release>-service-tls` and
`openidx-datastore-tls` Secrets together, run `helm upgrade`, and restart the
pods.

The overlay (`accessService.ziti.enabled`) is off until you give it a
controller: set `accessService.ziti.ctrlUrl` and `secrets.zitiAdminPassword`
with it.

```bash
helm install openidx deployments/kubernetes/helm/openidx \
  --namespace openidx \
  -f values-production.yaml
```

The chart generates `INTERNAL_SERVICE_TOKEN`, the secret the services present
to one another on calls no user makes, into the `<release>-internal-token`
Secret on the first install and keeps it on every upgrade. Set
`secrets.internalServiceToken` instead when the chart is rendered without a
cluster (Argo CD, Flux), because each such render would otherwise make a new
one. A value stored under the same key in `<release>-secrets` wins.

### Database roles

No service connects as the database owner. The chart writes two connection
secrets:

| Secret | Role | Read by |
|---|---|---|
| `<release>-db-url` | the owner (`postgresql.auth.username`, default `openidx`) | the migration Job and the backup CronJob |
| `<release>-db-app-url` | `DATABASE_URL` as `openidx_app` (`NOBYPASSRLS`, the role row-level security applies to); `DATABASE_BYPASS_URL` as `openidx_bypass` (`BYPASSRLS`, for background work that reads across organizations) | every service |

This matches how compose runs the services. A service started with
`APP_ENV=production` refuses to start without `DATABASE_BYPASS_URL`.

With the bundled PostgreSQL, the chart generates both role passwords on the
first install and keeps them on every upgrade. It stores them in the
`<release>-db-roles` hook Secret. The bootstrap hook sets them on the server
before the migrations run. It also gives the owner `BYPASSRLS`, as compose's
`bootstrap.sql` does, so that migration 231 can remove the `app.bypass_rls`
clause from the policies. Set `secrets.appPassword` and
`secrets.bypassPassword` when the chart is rendered without a cluster (Argo
CD, Flux), because each such render would otherwise generate new passwords.
With `pgcat.enabled`, `openidx_app`'s password is `pgcat.password`.

**Upgrading from v1.42.0 or earlier.** The first upgrade moves every service
from the owner to `openidx_app`. The bootstrap hook sets the new passwords
before the pods roll, so no manual step is needed with the bundled database.
Migration 231 has already run on such an install, and it left the
`app.bypass_rls` clause in place, so the clause is still there after the
upgrade. To remove it, follow "The bypass role" in
`docs/runbooks/enforce-rollout.md`.

### The audit service's edge port

The API Ingress sends `/api/v1/audit` to the audit service's `edge` port
(8014), not its `http` port (8004). The listener behind `edge` serves every
audit route except event ingestion (`POST /api/v1/audit/events`), which is for
the platform's own services: an Ingress cannot match on method, so it cannot
refuse that POST while passing the console's `GET` of the same path. A custom
Ingress or gateway in front of the audit service should do the same.

### An external database

`postgresql.enabled=false` points the chart at a database you run. Use
External Secrets for its connection strings (below). Create `openidx_bypass`
and set the passwords of `openidx_app` and `openidx_bypass` yourself; the
commands are in "The bypass role" in `docs/runbooks/enforce-rollout.md`. The
migration Job connects with the owner's DSN in `<release>-db-url` and needs
two things a plain application role does not have:

1. **`CREATE ROLE`, once.** Migration v53 provisions `openidx_app` — the
   `NOSUPERUSER NOBYPASSRLS` runtime role the row-level-security belt is
   enforced against. Either give the migration role `CREATEROLE`, or create the
   role yourself before the first install and v53 will skip it:

    ```sql
    CREATE ROLE openidx_app LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
    ```

    (With the bundled PostgreSQL a hook Job does exactly this — see
    `migrations.roleBootstrap` — because the subchart creates `openidx`
    without `CREATEROLE`. That Job does not render when
    `postgresql.enabled=false`, since the chart has no superuser credential
    for a database it does not run.)

2. **Ownership of the schema.** Migrations create and alter every table, and the
   RLS belt is `FORCE`d, so the owner is subject to its own policies. The
   migrator sets `app.bypass_rls` for the duration of each migration
   transaction, which is what lets a non-superuser owner run the seeds. Give
   the owner `BYPASSRLS` as well, before the first install: without it migration
   231 leaves the `app.bypass_rls` clause in the policies
   ([the bypass, by install type](https://github.com/mhmtgngr/openidx/blob/main/docs/SECURITY-TENANCY.md#the-bypass-by-install-type)).

`redis.enabled=false` needs nothing beyond a reachable URL.

### External Secrets Operator

For production, use External Secrets Operator to pull secrets from AWS Secrets Manager, HashiCorp Vault, or other providers:

```yaml
externalSecrets:
  enabled: true
  refreshInterval: "1h"
  secretStoreRef:
    name: aws-secrets-manager
    kind: ClusterSecretStore
  remoteKeyPrefix: "openidx"
```

Store these connection strings under `<remoteKeyPrefix>/`:

| Key | Role | Becomes |
|---|---|---|
| `database-url` | the owner | `DATABASE_URL` in `<release>-db-url`, for migrations and backups |
| `database-app-url` | `openidx_app` | `DATABASE_URL` in `<release>-db-app-url`, for the services |
| `database-bypass-url` | `openidx_bypass` | `DATABASE_BYPASS_URL` in `<release>-db-app-url` |
| `redis-url` | | `REDIS_URL` |
| `encryption-key` | | `ENCRYPTION_KEY`, 32 characters |
| `access-session-secret` | | `ACCESS_SESSION_SECRET`, 32 random characters or more |
| `audit-chain-secret` | | `AUDIT_CHAIN_SECRET`, 32 random characters or more |
| `vault-kek` | | `VAULT_KEK`, from `openssl rand -base64 32` |
| `recordings-encryption-key` | | with `pamBroker.enabled: true`: `RECORDINGS_ENCRYPTION_KEY`, from `openssl rand -base64 32` |
| `elasticsearch-username`, `elasticsearch-password` | | with `externalSecrets.elasticsearch: true` |
| `ziti-admin-password` | | with `accessService.ziti.enabled: true` |

Up to v1.42.0 the services read `database-url`, the owner. Add
`database-app-url` and `database-bypass-url` before you upgrade. Until both
exist, `<release>-db-app-url` does not sync and the new service pods wait for
it. The services never fall back to the owner.

### Scaling

Enable horizontal pod autoscaling:

```yaml
identityService:
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 10
    targetCPUUtilizationPercentage: 80

oauthService:
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 10
    targetCPUUtilizationPercentage: 80
```

### Disabling Services

Disable services you don't need:

```yaml
governanceService:
  enabled: false

provisioningService:
  enabled: false
```

The access service reaches governance and audit at the chart's own Services.
With either one disabled, set `config.governanceUrl` or `config.auditUrl` to the
one you run. Without it, a route that carries a policy refuses its requests
(governance), and access-proxy audit events are lost (audit).

With `serviceTLS.enabled`, these calls and the verification tier's key fetch
are https. A service trusts the `ca.crt` of the certificate's Secret besides
the system's certificate authorities, and the certificate must carry the Service
names.

## Upgrade

Read [Upgrading](upgrading.md) and the release notes first.

```bash
helm upgrade openidx deployments/kubernetes/helm/openidx \
  --namespace openidx \
  -f values-production.yaml
```

An install that kept the old default issuer or ingress hosts has to set its
own before the upgrade renders, including with `--reuse-values`, which carries
the old defaults forward. Relying parties that were configured with the old
issuer need the new one.

## Uninstall

```bash
helm uninstall openidx --namespace openidx
```

## Verify

```bash
# Check pods
kubectl get pods -n openidx

# Check services
kubectl get svc -n openidx

# Check ingress
kubectl get ingress -n openidx

# View logs
kubectl logs -n openidx -l app.kubernetes.io/component=identity-service

# Port-forward for debugging
kubectl port-forward -n openidx svc/openidx-identity-service 8001:8001
```

## Chart Structure

```
helm/openidx/
├── Chart.yaml               # Chart metadata and dependencies
├── values.yaml              # Default values
├── values-prod.yaml         # Production profile (External Secrets, HA)
├── values-small.yaml        # Production settings on one node
└── templates/
    ├── _helpers.tpl          # Template helpers
    ├── configmap.yaml        # Service configuration
    ├── secrets.yaml          # Kubernetes/External secrets
    ├── serviceaccount.yaml   # Service account
    ├── ingress.yaml          # API + admin console ingress
    ├── hpa.yaml              # Horizontal pod autoscalers
    ├── pdb.yaml              # Pod disruption budgets
    ├── networkpolicy.yaml    # Optional hardened network profile
    ├── generated-keys.yaml   # Keys made on the first install and kept
    ├── internal-tls.yaml     # CA and certificates inside the install
    ├── first-setup-job.yaml  # Console address, first administrator's password
    ├── migrate-job.yaml      # DB migrations (post-install/pre-upgrade hook)
    ├── opa.yaml              # OPA policy engine (Deployment + Service)
    ├── servicemonitor.yaml   # Opt-in Prometheus scraping (all 8 services)
    ├── backup-cronjob.yaml   # Opt-in encrypted backups (PVC or S3)
    ├── prometheus-rules.yaml # Alerting rules
    ├── alertmanager-config.yaml
    ├── identity-service.yaml
    ├── governance-service.yaml
    ├── provisioning-service.yaml
    ├── audit-service.yaml
    ├── admin-api.yaml
    ├── oauth-service.yaml
    ├── gateway-service.yaml
    ├── access-service.yaml
    ├── admin-console.yaml
    ├── pam-broker.yaml       # Guacamole-based PAM session brokers
    ├── ziti-fabric.yaml      # OpenZiti controller/router (ZTNA overlay)
    └── NOTES.txt             # Post-install notes
```
