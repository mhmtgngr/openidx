### Security
- **Only an administrator changes a PAM entry's pinned SSH host key, and an
  `edit` grant no longer moves a stored credential to another machine or
  account.** A user who is not an administrator now needs to send a new secret
  to change the hostname, port, username or domain of an entry that keeps one,
  and cannot link an entry to a
  credential entry, move an entry whose secret is rotated, or remove an RDP
  gateway or `password-regex`.

  Upgrade note: an API client that did one of these with an `edit` grant, or
  that leaves these settings out of a save, gets a 403
  (`entry_policy_admin_only`, `target_change_needs_credential`,
  `target_change_rotated_credential` or `credential_link_admin_only`).
