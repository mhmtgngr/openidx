### Fixed
- **PAM entries on the OpenZiti overlay whose address was changed earlier reach
  the new address.** The OpenZiti reconcile now rewrites an entry's `host.v1`
  configuration when it differs from the entry's hostname and port, and records
  `pam.overlay_target_repaired` in the audit trail. An address that may not be
  reached is not written.
