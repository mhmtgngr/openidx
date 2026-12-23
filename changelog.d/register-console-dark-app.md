### Changed
- **The console dark-app registration script needs a dialable upstream.**
  `scripts/register-console-dark-app.sh` used to default `CONSOLE_UPSTREAM` to a
  loopback address, which the reconciler refuses as a route target, so the
  console route it registered was never served. The script now exits with a
  message when `CONSOLE_UPSTREAM` is unset or names a loopback address, and
  otherwise writes the route as before.

  Upgrade note: set `CONSOLE_UPSTREAM` to the console's `host:port` on an
  address the edge router can dial before running the script again.
