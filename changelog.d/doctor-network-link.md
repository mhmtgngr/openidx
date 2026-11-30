### Added
- **The agent doctor tells "no network", "no internet" and "sign-in page" apart
  from "the server is unreachable".** A new first network check (`link`) reads
  the operating system's own view: whether any interface is up with an address,
  and the system's connectivity verdict (NetworkManager on Linux, the connection
  profiles on Windows). New codes, appended to the support-code table:
  `NO_NETWORK` (no server check is run, they would all fail for that one
  reason), `CAPTIVE_PORTAL` (a sign-in page holds the way out), and
  `NO_INTERNET` (said only when the server cannot be reached either; an internal
  server that answers is not held up by a missing internet). The agent sends
  nothing to any third-party address for this. The server maps the three codes
  onto new causes on the ladder's network rung, with en/tr wording in the
  console and in `openidx-agent doctor`. Needs the next agent release.
