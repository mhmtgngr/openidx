### Fixed
- **Importing an overlay service works again.** Importing a discovered Ziti
  service, one at a time or in bulk, failed on every install: the service row
  left out its host and port, which the schema requires, so the import was
  rolled back and answered an error. The imported service now gets the same
  placeholder host and port that the controller mirror uses, and its route is
  created as before.

  Upgrade note: nothing to do. Services that were already imported are not
  changed; an import that failed before this fix left no rows behind, so it can
  be run again.
