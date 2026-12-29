### Fixed

- **A device is told its state when its organization has no posture check
  enabled.** `GET /api/v1/access/agent/config` left `enrollment_status` and
  `device_trusted` out of that answer, so the app, and now the tray, could not
  say whether the device was enrolled or trusted.
