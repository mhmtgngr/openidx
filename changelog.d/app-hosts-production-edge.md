### Added
- **Application hosts on the production compose.** With `ACCESS_APPS_DOMAIN` set,
  `nginx-proxy` serves `*.<that domain>` from its own HTTPS block, with the
  operator's wildcard certificate. Requests reach access-service with the host
  name the client asked for; APISIX is not in that path.

### Fixed
- **nginx-proxy joins openidx-network.** The production edge was on the default
  network only, and the services it proxies to are on openidx-network, so nginx
  could not resolve them when it started. It now joins both networks.

### Security
- **Application hosts drop client-sent organization and forwarding headers.**
  A client's `X-Org-Slug`, `X-Org-ID`, `Forwarded` and `X-Forwarded-Prefix` are
  deleted at the edge, and `X-Forwarded-For` is set from the connection, not
  appended to what the client sent. Names outside the wildcard, and the bare
  domain, get no answer on port 443 and on port 80 (the connection is closed).
- **Application responses keep their own headers.** The edge no longer adds the
  console's Referrer-Policy, X-Frame-Options or Content-Security-Policy to an
  application's responses; it sets only Strict-Transport-Security there.
- **access-service's own routes are not served on a name under the apps
  domain.** A published name's paths are the application's, `/health` and
  `/metrics` included; a name no application holds answers 404 on every path.

### Upgrade notes
- The network fix under Fixed applies whether or not `ACCESS_APPS_DOMAIN` is set.
  Apart from it, nothing changes unless `ACCESS_APPS_DOMAIN` is set. Set it to the wildcard base
  (for example `apps.example.com`), add a wildcard DNS record, and put the
  certificate in `OPENIDX_APPS_TLS_DIR`. The certbot sidecar cannot issue a
  wildcard certificate; renew it yourself and restart `nginx-proxy`. See
  `deployments/docker/README.PRODUCTION.md`, "Application Hosts".
- Put these values in `.env`. Compose does not read `.env.local` for them unless
  every command passes `--env-file`.
- access-service on the production compose now receives `ACCESS_APPS_DOMAIN`
  too, so bare-label publishing uses the same domain as the edge.
- Set `OIDX_TRUSTED_PROXIES` in `.env` to the edge's address on openidx-network
  (the README gives the command). Without it, access-service counts every
  application request against one per-IP rate-limit bucket and its IP rules see
  the edge's address.
- With `ACCESS_APPS_DOMAIN` set, plain HTTP for a name that matches no server is
  closed (444) instead of redirected to the console's host name.
