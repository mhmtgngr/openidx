### Fixed
- **A publish whose overlay step fails says so.** Publishing with Ziti or BrowZer, and consolidating an application,
  answer 502 when the step fails, where they logged it and answered success. A first publish leaves no route behind,
  an existing route keeps the overlay settings it had, and a consolidation removes no route.
- **Consolidating no longer turns BrowZer on while `BROWZER_ENABLED` is off.** It is refused with 400 before anything
  changes.
- **The overlay is given the target's own host and port.** An application stored with a target without `http://` was
  hosted as `localhost:80`; a target that names no host is refused.

### Upgrade notes
- With `BROWZER_ENABLED` off, consolidating an application that has BrowZer on a per-path route is now refused.
