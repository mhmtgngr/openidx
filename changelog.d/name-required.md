### Added
- **`EDGE_BIND_ADDRESS` for the production Compose install.** Publishes ports 80
  and 443 on one address of the host instead of all of them, for a host where
  another program has one of those ports on another address.

### Fixed
- **A user, role, group or application can no longer be saved without a name.**
  The API accepted an empty body and created a nameless record, and an update of
  a user, role or group that left the name out erased it. Both now answer 400
  with `name_required`.
- **The API documentation describes users as the identity service reads them.**
  It named `username`, `email`, `first_name` and `password`, which the service
  ignores, so a client that followed it created a user without a name, an
  address or a password. The schemas and every example now use `userName`,
  `name` and `emails`, and set the password with its own request.
