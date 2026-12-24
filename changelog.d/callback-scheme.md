### Changed
- **The sign-in return address takes its scheme only from a trusted hop.** The
  proxy built `redirect_uri` from any `X-Forwarded-Proto`, including a
  client's. It now uses the connection's TLS, and believes the header only from
  an address in `OIDX_TRUSTED_PROXIES` or `OIDX_EDGE_TRUSTED_CIDRS` (loopback
  by default), the rule the application's `X-Forwarded-Proto` already follows.

### Upgrade notes
- **Act before upgrading if an edge in front of the access service ends TLS and
  is not a trusted hop**, on the compose installs and the Helm chart alike
  (Helm: `config.trustedProxies`). Without it the return address is built with
  `http://`, `/oauth/authorize` refuses it as not registered, and nobody can
  sign in through the built-in proxy. Put the edge's address in
  `OIDX_TRUSTED_PROXIES` (or `OIDX_EDGE_TRUSTED_CIDRS`).
