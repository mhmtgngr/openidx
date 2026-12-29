### Changed
- **A privileged session's address is no longer written to browser storage.**
  The console hands it to the session window directly, once. Keep the console
  tab open until the session appears; if the tab is closed or reloaded first,
  the window says the link has expired and the session is launched again.
