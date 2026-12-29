### Added
- **Vendor web sessions are recorded, watched and ended.** For external users, the built-in
  identity-aware proxy records each request (time, method, path without query, status,
  application, client address) and refuses one it cannot record. The sponsor is told when a
  session starts, sees it with its latest requests, and can end it; administrators can too.
  `VENDOR_WEB_JOURNAL_RETENTION_DAYS` (90) sets how long the record is kept.
  Requests APISIX carries itself after asking forward-auth are recorded too, without a status.
