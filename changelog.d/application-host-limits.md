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

### Upgrade notes
- The access service's listener accepts request headers of up to 64 KiB (was
  16 KiB). The access service's own paths keep a 20 KiB ceiling and answer 431
  above it; application hosts accept the larger size.
- An application's long upload, event stream or silent WebSocket that was cut at
  the access service's former 30 or 60 second limits now completes. The edges in
  front of the access service still set their own limits; they are changed by a
  later release, not by this one.
