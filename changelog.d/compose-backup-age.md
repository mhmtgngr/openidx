### Fixed

- On the Compose production stack the `OpenIDXBackupStale` alert now watches the
  `backup-scheduler`'s backups: admin-api mounts the backup directory read-only
  and reports the age of the newest dump. Run `docker compose up -d` to recreate
  admin-api; Prometheus runs with `--profile monitoring`.
