### Added

- **`openidx-agent status`** says what the device is allowed to do: it asks the
  running service, and where there is none it asks the server.

### Changed

- **The tray and the agent's status use the companion app's words for a
  device:** Not enrolled, Waiting for approval, Enrolled, Trusted and Revoked,
  with On hold, Not accepted and Cannot check with the server beside them. The
  tray used to say "enrolled" for a device still waiting for an administrator.
- **The tray's dialogs are in Turkish on a Turkish system**, English otherwise:
  device health, the remote-support question, access requests, updates, About
  and refused connections, which were English whatever the language. What a
  posture check found, how to fix it and the server's own reason for a refusal
  are shown as they arrive, in English.
