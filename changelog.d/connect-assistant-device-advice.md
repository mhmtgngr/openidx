### Changed
- **A place that opens without your device is not held up by your device.**
  `POST /api/v1/access/my/diagnose/target` used to stop at the device's rungs
  (network, agent, tunnel, device trust) for every place. A privileged entry is
  brokered in the browser and needs the person's device only when
  `PAM_DEVICE_GATE` enforces (and never for an external account); a browser
  application or a link never needs it. For those places a device problem is
  now reported as `advisory`: still said, and the place's own rungs are judged.
  Only a dark application, reached through the agent's tunnel, or a privileged
  entry under an enforcing device gate is stopped by it. A folder now lists its
  places unless the device fails and every place in it needs the device.
  `POST /my/diagnose` (the device on its own) is unchanged.
