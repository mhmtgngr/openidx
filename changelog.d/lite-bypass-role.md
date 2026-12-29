### Fixed

- **Lite install:** the services now get the database role that work across
  organizations needs. Without it, a published application's own host answered
  404 and background jobs found no rows. (#1323)

### Upgrade notes

- **Lite install:** run `scripts/lite-up.sh` to upgrade. It adds
  `OPENIDX_BYPASS_PASSWORD` to an existing `.env`, and a new `db-roles` job sets
  the role's password in the existing database. A plain `docker compose up`
  stops with the name of the missing variable.
