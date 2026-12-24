### Fixed
- **A route row with an empty column is served again.** A `proxy_routes` row
  with no value in `require_auth`, `preserve_host`, `priority`, `created_at` or
  `updated_at` (hand-written SQL, a restore, an import) made the host answer
  503 and its route fail to load. Such a row is read with the column's default,
  and one with no `require_auth` asks for sign-in. A row with no `enabled`
  value is not served, as before, and is now shown as disabled. The
  pre-upgrade assignment report prints the same readings.
