### Added
- **The `openidx` command signs people in.** `openidx login` (through the browser,
  with PKCE and a loopback redirect), `logout`, `whoami`, `apps`, `requests` and
  `ssh`, which connects with a certificate made for that one call. See
  `docs/docs/guides/CLI.md`.
- A public OAuth client may register a loopback address without a port
  (`http://127.0.0.1/callback`) and be answered on any port (RFC 8252 §7.3).

### Upgrade notes
- A migration adds the public OAuth client `openidx-cli` to the default
  organization, with access to OpenIDX's APIs. Delete it if people should not
  sign in from the command line.
