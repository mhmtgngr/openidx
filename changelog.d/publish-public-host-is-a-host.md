### Fixed
- **A publish takes only a host name as the public host.** A public host with a
  path, a query, a user name, a space or other characters was stored as part of
  the route's address and answered as published, while no sign-in return address
  was registered for it, so nobody could sign in. Every publish path now refuses
  it with 400 `from_url_refused` and stores nothing.

### Upgrade notes
- An application already published on such a value cannot be published or
  consolidated again until it is given a host name (letters, digits, hyphens and
  dots, with an optional port).
