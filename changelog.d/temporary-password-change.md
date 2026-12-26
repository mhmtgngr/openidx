### Added
- **A password an administrator sets or resets is changed at the next sign-in.**
  The request to do so was stored and never acted on, so such a password stayed
  good for as long as its owner left it. The sign-in page now asks for a new
  password once every factor is proven, then finishes the sign-in and ends the
  person's other sessions. A passkey, a sign-in link or another provider does
  not use the password and is not asked.

### Fixed
- Changing your password to one the policy refuses says why. It answered
  "internal server error".

### Upgrade notes
- `POST /api/v1/identity/users/{id}/set-password` sets a temporary password
  unless it is the caller's own. A script that sets one for an account that
  signs in unattended sends `"temporary": false`.
- People marked earlier, by **Force Password Reset** in bulk operations, by
  a lifecycle policy or by a directory password reset, are asked at their next
  sign-in with a password.
- A client that posts to `/oauth/login` itself has to handle
  `password_change_required` (`POST /oauth/login/change-password`).
