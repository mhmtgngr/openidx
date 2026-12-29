### Changed

- **A device with a key signs every request, not only its reports.** Agents
  from this release sign each request that carries the device's credential:
  configuration, claiming, remote-support consent and connection, reports,
  command results and diagnostics. The server requires it on all of them from
  the first one it sees, so a copy of the agent's token alone is refused there
  too. Agents that sign only their reports, and devices without a key, work as
  before, and so does a device rolled back to an older agent. Migration 281
  records which devices sign. A program of your own that posts Windows app
  discovery with the token of such an agent is refused until it signs too
  (`api/agent-v1.yaml`), and a device that signs gets no configuration while its
  clock is more than five minutes off; its reports were already refused then.

### Security

- **A device's signed request is accepted once.** The server refuses a signature
  it has already seen, on every replica. Redis is not involved, so an outage of
  Redis neither stops the agents nor weakens the check.
