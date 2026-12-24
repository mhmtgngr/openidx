### Fixed

- **Sign-ins to published applications shared one person's allowance.** The
  code exchange that ends each of them comes from access-service, so the
  limiter counted all of them as one address and refused them after
  `RATE_LIMIT_AUTH_REQUESTS` (20) a minute across the install. The exchange now
  carries `INTERNAL_SERVICE_TOKEN` and is not counted; the person's own sign-in
  still is, by their address.
- The first application published just after a start could be refused for up to
  half a minute. The platform's own names are now looked up at start.

### Upgrade notes

- oauth-service now needs `INTERNAL_SERVICE_TOKEN`, with the value
  access-service has. The Compose files and the Helm chart set it. An install
  that wires its own environment and leaves it out keeps the old shared limit.
