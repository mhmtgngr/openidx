### Security
- **A PAM `edit` grant no longer changes what protects an entry.** Reveal,
  approval, recording, moderation, dual control, exclusive checkout, break
  glass, the browser terminal, clipboard, file transfer, the RDP certificate
  check, the folder and tags that command rules are scoped to, connection
  settings other than those for how a session looks, and the address of an
  entry on the OpenZiti overlay are an administrator's. A website entry's
  stored password follows its URL's origin as a session entry's follows its
  hostname.

  Upgrade note: an editor who is not an administrator can no longer tighten
  these either. An API client with an `edit` grant must send back the values it
  read, and no longer leave booleans, `folder_id`, `tags` or settings out of a
  save; otherwise it gets a 403 `entry_policy_admin_only` naming the `field`.
  The codes `session_policy_admin_only` and `setting_admin_only` are replaced
  by it.
- **Connecting through a proxy route no longer turns off approval or recording
  set on its PAM entry.** Only an administrator's save, on the entry or on the
  route's credential settings, turns them off.

  Upgrade note: approval or recording turned on for such an entry in PAM
  Connections now stays on until it is turned off there or by a save of the
  route's credential settings. What the route itself asks for still applies.

### Fixed
- Saving an entry in the console no longer turns off its dual control,
  exclusive checkout and break-glass settings.
