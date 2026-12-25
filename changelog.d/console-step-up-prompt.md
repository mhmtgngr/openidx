### Added
- **The console asks for a second factor where a change needs one.** With
  `STEPUP_GATE=enforce`, a change refused for want of a recently verified second
  factor opens a prompt over the page, and goes on once the factor is confirmed:
  an authenticator code, a security key, a phone approval, a code by text or
  email, or a backup code. Signing out and in again is no longer needed.

### Changed
- `POST /api/v1/identity/mfa/push/challenge` also returns `challenge_code`, the
  number to match on the phone, to the person who raised the prompt.

### Fixed
- **A platform administrator can work in another organization while
  `STEPUP_GATE` enforces.** Their session was looked up in the organization they
  had selected instead of their own, so every change was refused however recent
  their second factor was.
