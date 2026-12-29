### Added
- **Linux agents learn of and install new releases.** Each release publishes a signed
  `latest-linux-<amd64|arm64>-<deb|rpm>.json` beside `latest.json`, on the release and on the agent channel. A Linux
  agent configured with `.../latest.json` reads the one for its architecture and package manager, and refuses a package
  for another platform. The package's root update timer installs it; `sudo openidx-agent update --apply` does so at
  once. The service, which is not root, answers `update now` with `available` (Agent Fleet: "x.y.z available").
  `scripts/agent-mirror.sh` and the box mirror carry the Linux packages and manifests. A custom feed for Linux must
  publish the per-package names, or be configured with a URL that does not end in `latest.json`.

### Changed
- On an enrolled device, `openidx-agent update --apply` installs nothing while the server cannot be asked for the
  organization's update ring.
- `openidx-agent update` reads the feed of the organization's update ring before the one in `agent.json`, as an install
  does, so a device that reaches only the box can update.
- On every platform the agent refuses a manifest that names a Linux package for another system.
- Installing a `.deb` update keeps local edits to `agent.env` without asking. On Linux and macOS the update directory
  must belong to the account that installs.

### Security
- **On Linux and macOS, an update that runs as root no longer takes orders from the service's account.** It does not
  use `update_trusted_cert` from an `agent.json` that account can write, nor carry out a downgrade asked for by the
  server named there.

### Upgrade notes
- If you sign your own Linux or macOS agent builds, put the certificate from `update_trusted_cert` in
  `/etc/openidx-agent/update-publisher.pem` (owned by root, not writable by others) before upgrading. Until then
  `openidx-agent update` stops with a message that names the file.
