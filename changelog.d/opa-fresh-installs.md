### Added
- **OPA knows delegated permissions.** The services send OPA what was delegated
  to the caller in the organization the request acts in
  (`input.user.delegated_permissions`), and the policy grants a delegate the
  routes a service guards with that permission. The service's own checks still
  apply (#980).

### Changed
- **A new install asks OPA and logs what its policy would refuse.** The
  generated Compose `.env` and a fresh Helm install put OPA in `observe`, which
  refuses nothing. The lite install runs no OPA (#980).

### Fixed
- **A cached OPA decision belongs to one request only.** It is kept under a
  SHA-256 digest of everything OPA was asked, where it was a 64-bit hash.

### Documentation
- The README no longer says that OPA has no rules for end users and API keys, or
  that it refuses every API key.

### Upgrade notes
- **An existing install keeps its OPA setting.** Compose stays off while `.env`
  does not name `ENABLE_OPA_AUTHZ`, and `helm upgrade` keeps what the running
  release has. `config.opaAuthz` is now empty by default instead of `off`: a tool
  that renders the chart with `helm template` cannot see the running release and
  gets `observe`, so set it explicitly there. If you drop `config.opaAuthz` from
  your values, the running value now stays; set `off` to turn OPA off. A ConfigMap
  of your own (`opa.policyConfigMap`) is unchanged; copy `delegated_routes` into
  it if you want that rule.
