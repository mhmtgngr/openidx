### Added

- **The companion app is in Turkish on a Turkish system**, English otherwise,
  with the same words for a device as the tray. What the server, the engine or
  a posture check reports in its own words is shown as it arrives.

### Changed

- **The app's banner for a revoked device says to ask an administrator to
  reinstate it**, as the tray and `openidx-agent status` do.

### Security

- **An enrolment link or QR code now asks first.** The app shows the server's
  address and sends nothing until the person agrees. An address that is not a
  plain web address (for example one with a `name@` before the host, or with
  letters outside ASCII) is refused.
