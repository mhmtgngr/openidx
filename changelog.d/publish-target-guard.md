### Security
- **A published application's address is checked where the platform connects to it.** The access service refuses a target that is a loopback, link-local or reserved address, or one of the platform's own addresses (its database, cache, controller, routers and this host), on every port. The check is made again at each connection, including discovery, the health check and the connection test.

### Upgrade notes
- A route or published application whose target is one of those addresses is no longer connected: the proxy answers 502, discovery records the refusal, and the health check reports it. List the targets with `SELECT name, to_url FROM proxy_routes WHERE enabled` and `SELECT name, target_url FROM published_apps`, and point each one at the application's address on a network the platform does not use.
- `NETWORK_TARGET_DENY_CIDRS` now also applies to published targets. When it is unset, its default `172.17.0.0/16` is refused for them too.
- Network resources now also refuse the platform's database, cache and other service hosts, by name and by address.
