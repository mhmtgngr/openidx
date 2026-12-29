### Added

- **SSH command rules for privileged sessions** (#976). Block, alert on or
  require approval for commands in brokered SSH sessions before they reach the
  target, scoped by connection, folder, tag, role or group, with a box to test
  a command. Matches are audited, reported to the user's sponsor and to the
  `pam.session.command_policy` webhook. It is a guard-rail, not a sandbox: see
  the privileged access guide.
- **Guacamole sessions under rules go through a gate in the access service**,
  set by `PAM_SSH_GATE_LISTEN_ADDR` and `PAM_SSH_GATE_ADVERTISED_ADDR`, and
  need `GUACAMOLE_PER_USER_IDENTITIES=true`. Where a launch of an entry with
  rules cannot be enforced it is refused. Entries without rules are unchanged.

### Fixed

- **SSH entries reached over OpenZiti now work in the browser terminal and
  through the command gate.** The access service was connecting to an address
  that only the OpenZiti broker's tunnel can reach. It now dials the entry's
  service with its own overlay identity, which is granted the dial on SSH
  entries' services only (entries already on the overlay get it at the next
  reconcile). While the overlay is down these launches are refused.
- An SSH certificate is refused for a connection whose command rules bind the
  caller.
