### Security

- **The console no longer puts its access token in a WebSocket handshake**
  (#965). The browser terminal, the remote-support viewers and the live audit
  stream open with a one-use ticket that works for 30 seconds, for one address.
  `POST /api/v1/access/ws-tickets` and `POST /api/v1/audit/stream/ticket` issue
  them.

### Changed

- The sign-in, invitation and password-reset pages send their requests through
  one client.

### Removed

- A token as a WebSocket subprotocol (`bearer.<token>`, `access_token_<token>`)
  is no longer accepted.

### Fixed

- The APISIX route files for Docker let WebSockets through to the access service
  and the audit stream, and the production one routes the whole audit API. The
  browser terminal, the remote-support viewers and the live audit stream could
  not open behind them.

### Upgrade notes

- A console tab left open across the upgrade needs a reload before a terminal,
  a remote-support viewer or the live audit stream opens.
- A script that opened these WebSockets with a token as the subprotocol sends an
  `Authorization` header instead.
- These WebSockets need Redis. Without it a browser cannot open them.
