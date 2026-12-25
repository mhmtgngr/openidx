### Added
- `values-small.yaml`: a production install of the Helm chart on one node, and a
  quick start for it in the Kubernetes guide.
- The chart generates what a production service refuses to start without, on the
  first install, and keeps it on every upgrade: the session, audit-chain and
  vault keys, a CA with certificates for the services and the bundled datastores,
  and a password for Elasticsearch.
- The first administrator gets a random password, kept in the
  `<release>-initial-admin` Secret, instead of the published one.
- CI runs each service's production start check on every values file of the chart
  (`tools/chartstart`), and installs the chart on kind with the services running
  and signs in (`scripts/kind-signin.sh`).

### Changed
- With `global.environment: production`, the default, service TLS and the
  controls a production service requires are on. The bundled PostgreSQL and Redis
  serve TLS and `database.sslMode` defaults to `require`.
- Image tags default to the chart's own release instead of `latest`, and
  `values-prod.yaml` no longer pins `v0.1.0`.
- `accessService.ziti.enabled` defaults to `false`: a production service refuses
  to start with the controller's published default password.

### Removed
- `config.viteApiUrl`, `config.viteOauthUrl` and `config.viteOauthClientId`. The
  published console image never read them.

### Fixed
- No service of the Helm chart could start in production, with any values file.
- The admin console was unreachable in Kubernetes: the chart used a port the
  image does not listen on, gave nginx no directory to write to, and routed
  neither the access, SAML and OAuth management APIs nor any API on the console's
  own host. Its address is now registered with the OAuth service.
- The gateway's health probes asked for paths it does not serve, so its pods
  never became ready.
- With `database.sslMode: require` the services could not connect through the
  pooler, which served no TLS. It now does, and uses TLS towards PostgreSQL.
  `pgcat.sslMode` had no effect and is gone.
- With `networkPolicy.enabled`, as in `values-prod.yaml`, the network policies
  refused the Ingress controller at every service but two, so nobody could sign
  in through the Ingress.
- The service monitor scrapes over HTTPS when service TLS is on.
- The install failed in a cluster without the Prometheus Operator, because of the
  alert rules. They are left out there.
- The verification tier could not fetch the signing keys over service TLS.
- `event-relay` and `verify-service` images get the version tags of a dispatched
  release.

### Upgrade notes
- **Helm, external secrets:** store `access-session-secret`,
  `audit-chain-secret` and `vault-kek` under your key prefix before upgrading,
  and with `accessService.ziti.enabled` also `ziti-admin-password`. The Secret
  does not sync until they exist. If the vault has been sealing with
  `ENCRYPTION_KEY`, that is, no `VAULT_KEK` was ever set, store the base64 of the
  encryption key itself as `vault-kek`, so what is sealed stays readable.
- **Helm, chart-managed secrets:** nothing to do. An upgrade keeps sealing the
  vault with the encryption key, now also written to `VAULT_KEK`.
- **Helm:** an install that relied on the overlay sets
  `accessService.ziti.enabled: true` and `secrets.zitiAdminPassword`.
- **Helm:** the bundled PostgreSQL, Redis and Elasticsearch restart once to serve
  TLS or ask for a password, and the services restart until they have. Plan a
  short interruption.
- **Helm, moving from development to production:** the services refuse to start
  while the seeded administrator still has the published password. Change it first.
- **Helm, `global.environment` other than production:** service TLS stays off and
  the controls stay as they were.
