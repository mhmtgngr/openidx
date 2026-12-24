### Changed
- **Application hosts have no total time limit.** An upload, an event stream or
  a WebSocket on an application's host lasts as long as it keeps moving. A read
  of the request body or a write to the client that makes no progress for 60
  seconds is cut. The access service's own paths keep their server-wide limits.
- **The wait for an application's first response header is 5 minutes**, on the
  direct path and on the overlay. Before, an overlay route gave up after 30
  seconds and a direct route had no limit.
- **The overlay transport is pooled per service.** Requests to one service reuse
  its connections; before, every request dialled a new circuit.

- **Application sessions have a request limit.** A proxy session on an
  application host may make 3000 requests per minute; a request over it gets
  429 with `Retry-After` and is not forwarded. A service account and a route
  without sign-in have the same limit, the latter counted per client address.
- **The `/access/.auth/` endpoints allow 120 requests per minute per client
  address.** Over it, 429 with `Retry-After`. The access service's general
  per-address limit (`RATE_LIMIT_REQUESTS`, by default 100 per 60 seconds)
  applies to these paths too, so at the defaults the effective limit is 100.
- **The application edges take larger bodies and headers.** The lite and
  production nginx application blocks and the Helm application-host Ingress
  accept a 1 GB body, read request headers of up to 64 KiB and wait 60 seconds
  of silence on a body read. The production block counts its concurrent
  requests against its own limit of 500 per address, not the console's 100.

### Upgrade notes
- The access service's listener accepts request headers of up to 64 KiB (was
  16 KiB). The access service's own paths keep a 20 KiB ceiling and answer 431
  above it; application hosts accept the larger size.
- An application's long upload, event stream or silent WebSocket that was cut at
  the access service's former 30 or 60 second limits now completes. The edges in
  front of the access service take the larger limits above.
- The APISIX edge now reads request headers of up to 64 KiB per line
  (`large_client_header_buffers 4 64k` in `apisix-edge/config.yaml`). The
  setting is APISIX-wide, not only for application hosts. Copy it into your
  APISIX configuration and restart APISIX. It sets no body limit (APISIX's
  default).
- The request limits apply only where the access service's rate limiter is on
  (`enable_rate_limit`). They count per session, not per user, so one person
  with several sessions has several allowances.
- Behind a reverse proxy, set `OIDX_TRUSTED_PROXIES` (Helm:
  `config.trustedProxies`) to the proxy's address. Until then every client has
  the proxy's address, and the per-address limits are shared by all of them:
  one busy client can get everyone a 429.
