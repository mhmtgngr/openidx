### Fixed

- `scripts/restore-postgres.sh` with client tools newer than the server failed
  after it had dropped the database. It now refuses before it changes anything.
  `backup restore` accepts such a dump.
- `backup restore`, the way back from the Helm chart's backups, reported success
  when it had failed. Over a database that was not empty nearly every statement
  failed and the old rows stayed. It now replaces the whole database in one
  transaction, and on an error changes nothing and exits non-zero. Stop the services first.
- `backup create` and `scripts/backup-postgres.sh` left the grants out, so on a
  new database the services' role could read nothing. The grants are kept, and
  restoring an older backup adds them.
- `backup` ignored `sslmode` in `DATABASE_URL`, could not use a password with
  escaped characters, and wrote the unencrypted dump readable by other users
  while it ran.
- `scripts/restore-postgres.sh` made the user running it the owner of the
  database, which locked the migrations out.

### Added

- CI restores a backup of every kind and upgrades the previous release's
  database (`scripts/db-lifecycle-drill.sh`).

### Changed

- The documented recovery point is 6 hours, the backup interval, not 1 hour,
  which no backup schedule here met.
