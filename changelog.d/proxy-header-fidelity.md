### Security
- **An application behind the built-in proxy is no longer sent `TRACE` or `CONNECT`, nor a protocol upgrade other than a WebSocket.** `TRACE` echoed the request, the identity headers the proxy injects included, to the script that sent it; `CONNECT` and other upgrades were forwarded to the application. Those are refused with 405 (`TRACE`, `CONNECT`) or 403 (other upgrades) before the route, the session or the application is reached.
- **An application's `Set-Cookie` that carries the proxy's own cookie name is dropped, and one that asks for a `Domain` wider than the application's host loses that attribute.** The browser would otherwise hold the application's value as the proxy's credential, or share the cookie with sibling hosts.
- **A `101` answer from an application is tunnelled only for a WebSocket the client asked for.** Any other protocol switch answers 502.

### Changed
- The application sees `X-Forwarded-Proto: https` when the connection to the proxy is HTTPS, or when a trusted hop (`OIDX_TRUSTED_PROXIES`, `OIDX_EDGE_TRUSTED_CIDRS`) declares `https`. A claim of `https` from any other hop is not believed.
- An application that sends no `Content-Type` gets none from the proxy, and a `404` with an empty body is passed through as sent. The proxy does not ask the application for a compressed body unless the client did.

### Upgrade notes
- Requests with method `TRACE` or `CONNECT`, and upgrades other than `websocket`, to an application route are refused. Clients that relied on them through the proxy must connect to the application directly.
- An application that set a cookie named `_openidx_proxy_session`, or one with a `Domain` attribute that is a parent of the application's host (for example `Domain=example.com` from `app.example.com`), now receives those cookies without the name or the attribute. An application that shares a login across sub-domains through such a cookie must set the cookie for its own host, or the login is not shared.
- The application sees `https` behind a TLS edge only when that edge's address is in `OIDX_TRUSTED_PROXIES` or `OIDX_EDGE_TRUSTED_CIDRS`. The default is loopback only.
