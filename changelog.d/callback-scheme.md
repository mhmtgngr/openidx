### Changed
- **The sign-in return address of an HTTPS route is always HTTPS.** The proxy
  built `redirect_uri` from any `X-Forwarded-Proto`, including a client's. On a
  host served by a route whose `from_url` is `https://` it is now `https` and no
  header is read. Elsewhere (path routes on OpenIDX's own host, and a route
  stored as `http://`) it is the connection's TLS, else `X-Forwarded-Proto`,
  else `http`, as before; a header value other than `http` or `https` is now
  ignored.

### Upgrade notes
- Signing in needs no new setting. Behind a reverse proxy it is still
  recommended to set `OIDX_TRUSTED_PROXIES` (Helm: `config.trustedProxies`) to
  the proxy's address and recreate the services: without it the application is
  told `X-Forwarded-Proto: http` and the per-address limits see one address for
  every client.
- Give a route that is served over HTTPS an `https://` `from_url`. A route
  stored as `http://` (quick create makes these) keeps working as before, but
  its return address still follows `X-Forwarded-Proto`. Either way
  `https://<host>/access/.auth/callback` must be among the `access-proxy`
  client's redirect URIs: publishing and the route API add it for a route
  that asks for sign-in.