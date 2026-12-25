### Fixed

- `cmd/rekey`, run with the services' `DATABASE_URL`, reported success without
  reading a row, so the old key still sealed everything it was thought to have
  left. It now refuses a database role that does not see every organization, and
  uses `DATABASE_BYPASS_URL` by default. v1.42.0 to v1.53.0 are
  affected: if you ran it there, run it again before you drop the old key.
- `openidx cell show` says when the database role cannot see the directory; it
  reported no placement.
