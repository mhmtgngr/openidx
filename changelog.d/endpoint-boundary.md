### Security

- The agent's control socket serves only the user the agent runs as, and is no
  longer placed in the shared temp directory: without `XDG_RUNTIME_DIR` it is in
  `~/.openidx/run`.
- A local port opened for a network app serves only programs of the same user.
- `insecure_skip_verify` counts only in an `agent.json` nobody else can write.
- The Windows tray believes the status pipe only when the service owns it.
- An enrollment token records the signed-in administrator as its author; a
  `created_by` in the request is ignored.
- The agent's control API refuses requests over 64 KiB.

### Fixed

- The desktop app shows the checks the server configured for the device, and the
  app and the service judge the results by one rule. A device part of which could
  not be checked is `unknown` in both.

### Upgrade notes

- Update the desktop app and the agent together on macOS and Linux: an older app
  looks for the control socket in the temp directory.
