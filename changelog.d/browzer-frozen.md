### Changed
- **BrowZer is frozen (ADR 0005).** The bootstrapper image in the reference compose file is pinned by digest instead of `:latest`, and a guard (`scripts/check-browzer-image-pin.sh`) keeps a tag-only or `:latest` reference out of the deployment files. The reference compose files (`docker-compose.yml` and `docker-compose.prod.yml`) pass `BROWZER_ENABLED` on with a `false` fallback, so an install that sets nothing runs without BrowZer.
- **The BrowZer route note.** A route with BrowZer on shows, in its expanded feature panel, what the kill switch reaches on that path: OpenIDX does not decide per request there; the kill switch removes only the Ziti sessions, and the Ziti identity when the account is closed.

### Fixed
- **Quick create no longer answers 201 for a route whose overlay step failed.** A failed Ziti or BrowZer step now answers `502` and removes the route it had just written, with its feature rows; before, the error was inside a `201` body and the route stayed behind.
- **Quick create refuses a BrowZer route while BrowZer is off.** A `browzer_enabled` request with `BROWZER_ENABLED` off is refused with `400` before anything is written. A quick create that asks for the overlay on an install without a feature manager answers `503`.

### Upgrade notes
- **BrowZer keeps running on an install that already has it.** The default was already `false` in the access service; only the reference compose files passed `true` when unset, and they now pass `false`. An install that sets `BROWZER_ENABLED` keeps its value, and an upgrade does not turn BrowZer off where it is set. An install with BrowZer routes keeps BrowZer on until those routes are moved to the identity-aware proxy; a new install does not start BrowZer unless `BROWZER_ENABLED=true` is set.
- **A new BrowZer route cannot be created while BrowZer is off.** Scripts that call `POST /api/v1/access/services/quick-create` with `browzer_enabled: true` on such an install now get `400`. Create the route with `ziti_enabled` only, or set `BROWZER_ENABLED=true` for the install.
- **Scripts that read `ziti_error` or `browzer_error` from a quick-create answer must read the status instead.** A failed step is now a `502`, with `error` naming the step, and nothing is left behind to clean up.
- **The bootstrapper image is pinned to `sha256:f6826da5…`**, the index the `latest` tag resolved to on 2026-12-23. An operator who moves to another build changes the digest in `docker-compose.yml` and notes it in their own change record.
