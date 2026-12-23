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
  address.** Over it, 429 with `Retry-After`.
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
  front of the access service take the larger limits above, except the APISIX
  edge, which keeps its own (`apisix-edge/config.yaml`).
- The request limits apply only where the access service's rate limiter is on
  (`enable_rate_limit`). They count per session, not per user, so one person
  with several sessions has several allowances.
