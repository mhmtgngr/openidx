### Changed
- **The repository names no site.** Host names, the home directory and the
  public address of one real deployment are gone from the shipped scripts, units,
  examples and tests. The operator scripts (`scripts/box-deploy.sh`,
  `dark-drill-live.sh`, `service-dark-bind.sh`, the self-heal edge check and
  `deployments/apisix-edge/seed-edge-routes.sh`) take the public host from
  `OIDX_SITE_HOST`, else from `OAUTH_ISSUER` in `~/.config/oidx/common.env`, and
  the applications' domain from `ACCESS_APPS_DOMAIN`.

### Removed
- One-off status notes and SQL written for one deployment, under
  `deployments/docker/`.

### Upgrade notes
- **BrowZer vhost certificate.** `BROWZER_VHOST_SSL_CERT` and
  `BROWZER_VHOST_SSL_KEY` now default to `/etc/nginx/tls/fullchain.pem` and
  `/etc/nginx/tls/privkey.pem`. If your front nginx has the certificate at the
  old default path, set both to that path before upgrading.
- **Edge scripts.** `TDV_CERT` and `TDV_KEY` are now `EDGE_TLS_CERT` and
  `EDGE_TLS_KEY`, by default `~/oidx-runtime/oidx-tls/fullchain.pem` and
  `key.pem`. When seeding an edge that was seeded before, set `EDGE_SSL_ID` to the
  id of its certificate object, so that is replaced rather than doubled.
- `deployments/docker/load-production-routes.sh` needs `PRODUCTION_DOMAIN`.
