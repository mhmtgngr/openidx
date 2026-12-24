### Security
- **The access proxy's sign-in returns only to a host that is served for the
  person's organization.** For the `access-proxy` OAuth client, `/oauth/authorize`,
  the login and consent steps and the token exchange now require the return
  address to be `<scheme>://<host>[:port]/access/.auth/callback` on one of
  OpenIDX's own hosts, or on the host of an enabled proxy route of the
  organization the person signing in belongs to. Being on the client's redirect
  URIs is no longer enough. Otherwise no code is issued, the browser is not sent
  to the address with a code or with an error answer (403, audited as
  `oauth_access_denied` with reason `return_address_not_served`), and a stored
  code buys no token. An `http`
  address qualifies on a route only when its `from_url` is `http`. Other OAuth
  clients are not affected.
- **Publishing writes only a plain host name to the `access-proxy` client.** A
  public host holding anything but letters, digits, hyphens, dots and a port is
  not registered, and the publish answer says so.

### Upgrade notes
- An address on the `access-proxy` client whose host no enabled route of the
  signing-in person's organization serves, and that is not one of OpenIDX's own
  hosts, no longer signs anyone in. Published applications need nothing. A host
  whose route was made by hand needs an enabled route on it.
- OpenIDX's own hosts are those of `ACCESS_PROXY_DOMAIN`, `PUBLIC_BASE_URL`,
  `OAUTH_ISSUER` and `APISIX_FORWARD_AUTH_URI` as the **OAuth service** reads
  them. If `ACCESS_PROXY_DOMAIN` names a host that none of the other three name,
  set it on the OAuth service too.
- A published host with an underscore in it is no longer written to the client
  by a later publish or save; an address already there stays.
- To compare the client's addresses with the hosts of enabled routes (run as a
  database role that reads every organization):
  - `SELECT jsonb_array_elements_text(redirect_uris) FROM oauth_clients WHERE client_id = 'access-proxy';`
  - `SELECT o.slug, r.host, r.from_url FROM proxy_routes r JOIN organizations o ON o.id = r.org_id WHERE r.enabled AND r.host IS NOT NULL ORDER BY 1, 2;`
