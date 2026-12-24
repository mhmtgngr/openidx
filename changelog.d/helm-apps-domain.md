### Fixed
- **Publishing by name works on the Helm chart.** With `ingress.appHosts` on,
  the access service now receives its domain as `ACCESS_APPS_DOMAIN`. Before,
  publishing an application with no explicit public host answered 400.

### Upgrade notes
- Installs with `ingress.appHosts` on get a rolling restart of the access
  service. Other renders do not change.
