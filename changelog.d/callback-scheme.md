### Changed
- **The sign-in return address takes its scheme from the route.** The proxy
  built `redirect_uri` from any `X-Forwarded-Proto`, including a client's. On a
  host a route serves it now uses the scheme of the route's `from_url` and reads
  no header. On other hosts (path routes on OpenIDX's own host) it uses the
  connection's TLS, else `X-Forwarded-Proto` when it is `http` or `https`, else
  `http`.

### Upgrade notes
- Signing in needs no new setting. Behind a reverse proxy it is still
  recommended to set `OIDX_TRUSTED_PROXIES` (Helm: `config.trustedProxies`) to
  the proxy's address and recreate the services: without it the application is
  told `X-Forwarded-Proto: http` and the per-address limits see one address for
  every client.
- A route served over HTTPS must have an `https://` `from_url`. A route stored
  as `http://` (quick create makes these) now always gets an `http://` return
  address, even when the browser came over HTTPS, and sign-in is refused if the
  `access-proxy` client does not hold it. Edit the route's `from_url` to
  `https://`, and make sure `https://<host>/access/.auth/callback` is among that
  client's redirect URIs: editing a route does not add it.
