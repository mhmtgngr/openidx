### Security

- In production a service refuses to start when `DATABASE_URL` or
  `DATABASE_READ_URL` connects as a superuser or a role with `BYPASSRLS`:
  row-level security does not apply to such a role, and nothing said so (#964).

### Fixed

- A migration and its record are one transaction. A failure between the two left
  a migration applied and unrecorded, and the next run failed on it.
- The migrators' lock is a PostgreSQL advisory lock. A run longer than 15 minutes
  could have its lock taken by another process, and a runner that died held it
  for as long.
- Several runners that start together all succeed; each looks again, under the
  lock, whether a migration is still due.

### Changed

- A migration's text goes to PostgreSQL whole, so `DO $$` blocks need no special
  layout. `NoTransaction` migrations can use `CREATE INDEX CONCURRENTLY`.

### Upgrade notes

- A production install whose services connect as the database owner or a
  superuser stops at start. Point `DATABASE_URL` at `openidx_app`, as the Compose
  files and the Helm chart do.
- Do not run an older release's migrator at the same time as this one: the two do
  not see each other's lock.
