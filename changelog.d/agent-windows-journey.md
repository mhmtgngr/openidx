### Added

- **The agent's service can write its log to a file.** A Windows service has no
  console, so its log could not be read. An administrator who sets
  `OPENIDX_AGENT_LOG_FILE` in the service's environment and restarts it gets the
  log in that file as well (it is not rotated).
- **The tray logs the device state its status line shows**, each time it changes
  (`tray: status`), for a tray started with its output redirected.

### Security

- **A revoke deletes every sealed copy of the fleet enrolment token.** When the
  server answers that a device is revoked, the agent now removes
  `enroll-token.sealed` as well as `enroll-token`.
