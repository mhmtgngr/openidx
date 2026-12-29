### Fixed

- **A Linux or macOS agent no longer installs the Windows installer.** The agent
  release channel names only the MSI, and `openidx-agent update --apply` off
  Windows put that file in place of its own program. It now reports that it
  cannot install it and changes nothing.
