### Security

- Remote support asks the person at the device by default. The operator used to
  choose, and the default was not to ask. Starting without asking now takes an
  administrator, a reason and a second factor proved just now, whatever
  `STEPUP_GATE` says. The device cannot join a session nobody allowed.
- Staff sessions are recorded on the server whenever recording storage is
  configured, as vendor sessions are. In production, storage without
  `RECORDINGS_ENCRYPTION_KEY` refuses the session.

### Added

- Remote Support → Session rules: whether to ask the person at the device, and
  whether to refuse a session that cannot be recorded. Migration 280 adds
  `remote_support_policies`.

### Upgrade notes

- Unattended servers: an agent that cannot ask anyone refuses the session. Start
  it without asking, as an administrator, or turn "Ask the person at the device"
  off in the session rules.
- Where recording storage is configured, viewing a computer needs Chrome or
  Edge. Asking for `transport: webrtc` is refused.
- If `RECORDINGS_STORAGE_PATH` is set in production, set
  `RECORDINGS_ENCRYPTION_KEY` too, or remote support stops.
