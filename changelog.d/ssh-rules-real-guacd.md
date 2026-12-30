### Fixed

- An SSH target pinned by its ed25519 or RSA host key is no longer refused by
  the browser terminal and the command gate when the server also holds other
  key types, as OpenSSH does by default.
- A Guacamole SSH session on an entry without command rules is now held to the
  entry's `ssh_host_key` pin. It was passed to guacd only when written as
  `host-key`. guacd chooses the key type it asks for, so a pin of another type
  now refuses the session: see the privileged access guide.
- SSH command rules: what is written in an editor in a Guacamole session is no
  longer judged as shell commands, and a command pasted together with the key
  that closes a full-screen program is judged, also where the prompt is slow to
  come back.
- `PAM_SSH_REQUIRE_HOST_KEY=true` now also refuses a Guacamole SSH session to an
  entry without command rules that pins no host key. It was applied to the
  browser terminal and to entries with command rules only.
- Credential rotation over SSH no longer refuses a server whose configured
  `host_key` is its ed25519 or RSA key when it also holds other key types.
