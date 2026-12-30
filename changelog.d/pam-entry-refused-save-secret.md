### Fixed
- **A refused change to a PAM entry no longer changes its secret.** The new
  secret was stored before the entry was saved, so a save that failed left a new
  version in the vault, or, for an entry that had no secret, one that made every
  later attempt to set it fail.
