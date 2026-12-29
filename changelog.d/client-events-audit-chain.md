### Added

- **Device, proxy and overlay events are tamper-evident and reach your SIEM.**
  Events in `unified_audit_events` (enrolling and revoking a device, access
  decisions, the kill switch, imported Ziti and Guacamole sessions) are sealed
  into a hash chain per organization and sent by the SIEM forwarder, like
  `audit_events`. `GET /api/v1/audit/chain/verify` answers for both: `intact`
  is false when either chain is broken, and `unified_events` has the figures of
  the second one. These events also keep the user and route they name after
  either is deleted.
- **The end of the audit chain is covered.** Each chain's newest sealed position
  is recorded with a signature, and verification reports a break when the chain
  does not reach it or holds another event there. The SIEM forwarder sends these
  heads as `audit.chain_head` events, at most every five minutes per chain, and
  `GET /api/v1/audit/chain/verify?head=` checks the database against one. The
  audit reference lists what is detected with and without a SIEM.

### Fixed

- **The SIEM forwarder no longer misses an event that was committed late.** Each
  row of `audit_events` is marked when it has been delivered, in place of a
  position in time.

### Upgrade notes

- **Migration 282 builds three indexes on `unified_audit_events` and one on
  `audit_events`.** Requests that record or read these events, sign-ins
  included, wait until it is done.
- **Events already sent to your SIEM are not sent again by the upgrade.** What an
  audit service of the previous release forwards after the migration has run is
  sent a second time by the new one, with the same event id. Keep the rolling
  update short if your SIEM bills by volume.
- **The events already in that table are sealed in steps,** up to 10,000 per
  organization every `AUDIT_CHAIN_INTERVAL`. `unified_events.unsealed_events`
  shows how many are left.
- **With `AUDIT_SIEM_ENABLED=true`, the events already in that table are sent
  too,** oldest first, at up to `AUDIT_SIEM_BATCH_SIZE` events every
  `AUDIT_SIEM_POLL_SECONDS`. New ones follow once the backlog is through. Raise
  the batch size for a large table, and expect the extra volume.
