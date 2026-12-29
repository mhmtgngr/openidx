### Changed

- **Backups run every 6 hours, the data-loss target.** This is the default of the
  Helm CronJob (`backup.schedule`), of the Compose `BACKUP_SCHEDULE` and of the
  systemd `oidx-pg-backup.timer`. The chart and the systemd install's alert on a
  stale backup fires after 7 hours instead of 26.
- **One alert rule file for the Compose and systemd installs.**
  `deployments/monitoring` loads `deployments/docker/prometheus/alert_rules.yml`,
  and the rules the Helm chart shares with it are the same in both. The Compose
  installs gain the rate limiter, trusted proxy, database pool, goroutine, JWKS,
  read replica and backup rules, and the chart the database pool and goroutine
  rules. The backup rule reads a metric that only the systemd install's script
  writes: the Compose install's backups are still not watched.

### Removed

- The separate rule file of `deployments/monitoring`. Its `OpenIDXServiceDown`,
  `OpenIDXHighErrorRate` and `OpenIDXHighLatencyP99` rules are replaced by
  `ServiceDown` (after 1 minute), `HighErrorRate` (critical) and
  `HighRequestLatency` (p95 over 2 seconds).

### Upgrade notes

- Four times as many backups are made, so they take about four times the disk.
  The chart now keeps the newest 28 (`backup.retentionCount`, was 7), still seven
  days: check that `backup.pvc.size` (20Gi) holds them. Copies in S3 are not
  pruned, so there they add up four times as fast. Compose still keeps 7 days,
  and the systemd script 14 days locally and 30 off the box.
- A schedule or retention you set yourself does not change. A Compose `.env` made
  from an earlier `.env.production` holds `BACKUP_SCHEDULE=0 2 * * *`: set
  `0 */6 * * *`. With a schedule of your own, set `backup.staleAfterHours` to
  match. A `backup.retentionCount` of your own now covers a quarter of the time
  if you keep the default schedule: 7 is less than two days.
- Systemd installs: copy the new `oidx-pg-backup.timer` and run
  `systemctl --user daemon-reload`. A monitoring stack started from
  `deployments/monitoring` needs to be recreated, and silences or routes that
  name the removed alerts need the new names.
