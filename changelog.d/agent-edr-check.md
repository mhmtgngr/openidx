### Added
- **New agent check `edr`: is the endpoint detection product running?** An
  administrator names products from a fixed list (`defender_for_endpoint`,
  `crowdstrike`, `sentinelone`, `elastic_defend`, `cortex_xdr`) and/or the exact
  service or process name of one the list lacks (`services`); the check needs
  at least one of the two. The agent only reads whether the service (Windows
  service control manager) or process (Linux process table, macOS `pgrep`) is
  running; it never talks to the product. A product the agent has no name for
  on that system is reported as not judged, not as a failure. Service names are
  taken from vendor documentation: verify on a test device before making the
  check critical. Windows, macOS and Linux; needs the next agent release.
  "Why can't I connect?" words a failed `edr` check (en/tr).
