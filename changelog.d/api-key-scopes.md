### Security
- **An API key's scopes limit it.** They were stored and shown but never
  checked. `read:users` now allows GET and HEAD under `/api/v1/users`,
  `write:users` the other methods, and the same for every other resource. A key
  without scopes works as before.
- **Rotating a service account's key revokes the old ones.** The rotation
  answered with a new key and left the old ones working. The new key now also
  keeps the scopes of the newest key it replaces.
- **An API key stops working when it expires.** A service could accept it for up
  to an hour longer.

### Upgrade notes
- A key with scopes gets 403 `insufficient_scope` outside them; the answer names
  the scope it needs. Check the keys that have scopes before upgrading, and
  create them again with the right ones. `write` does not include `read`.
- A new key's scopes must have the form `read:<resource>` or
  `write:<resource>`.
- If you rotated a service account's key before, revoke its older keys under
  Service accounts: they are still active.
