### Fixed
- **A route whose idle or absolute timeout is empty in the database is served.** Its host answered 503; the values now
  read as the defaults (900 and 43200 seconds).
