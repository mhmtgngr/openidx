### Security

- The agent installers (`install.sh`, `Install-OpenIDXAgent.ps1` and
  `trust-and-install-openidx-agent.ps1`) now install a download only when the
  release's `SHA256SUMS` lists it with the same SHA-256. When `cosign` is
  installed, `SHA256SUMS` must also carry the signature of the agent release
  workflow.
- Agent releases publish `SHA256SUMS` (MSI, deb, rpm and the install scripts),
  its keyless cosign signature and certificate, SLSA provenance for each listed
  file, and `install.sh`. The box update mirror carries the checksum files.

### Upgrade notes

- Put `SHA256SUMS`, `SHA256SUMS.sig` and `SHA256SUMS.pem` in
  `AGENT_DOWNLOADS_DIR` beside the installers, and run
  `scripts/agent-mirror.sh` again for a mirrored release. Without them the
  installers install nothing.
- For packages you built yourself, or a release from before this one, write your
  own `SHA256SUMS`; on a machine with `cosign`, also pass
  `--unsigned-checksums` (`-UnsignedChecksums` in PowerShell).
