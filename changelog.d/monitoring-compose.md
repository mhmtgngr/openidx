### Changed
- `ALERTMANAGER_CONFIG_FILE` names an Alertmanager configuration outside the
  repository, for the full, production and lite Compose installs.

### Fixed
- In the production Compose install, Prometheus could not scrape the services,
  which answer over TLS only, so every service was reported down. It now uses
  HTTPS and the install's own certificate authority.
- Alertmanager no longer posts alerts to an admin-api address that does not
  exist (#1004). It shows them; the file says how to have them delivered. CI
  checks the Alertmanager and Prometheus configurations.
