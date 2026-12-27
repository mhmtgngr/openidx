### Added

- Metrics for the agent fleet: `openidx_agents_by_state`,
  `openidx_tunnel_policy_pending` and `openidx_tunnel_policy_gaps`.
- The Compose and Helm installs load the four agent and tunnel alerts, which
  only the systemd install had.

### Changed

- A device that runs the current tunnel policy but cannot enforce part of it
  shows as *applied in part* (`tunnel_policy_state: applied_with_gaps`) and is
  counted apart from the devices that applied it fully.

### Fixed

- The server dropped the `name_resolution` gap agents report.
