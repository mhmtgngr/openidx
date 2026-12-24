### Fixed
- **A publish takes only a host name as the public host.** A public host with a
  path, a query, a user name, a space or other characters was stored as part of
  the route's address and answered as published, while no sign-in return address
  was registered for it, so nobody could sign in. Every publish path now refuses
  it with 400 `from_url_refused` and stores nothing.
- **The host built from an application's name is always a host name.** With no
  public host given, the name's punctuation and accented letters went into the
  host as they were (`Bob's App` gave `bob's-app.<apps domain>`), a host no
  browser reaches. The name now gives one label of letters, digits and hyphens
  (`Müşteri Portalı` gives `musteri-portali`), and a name with no such letter or
  digit is answered with 400 asking for a public host.

### Upgrade notes
- An application already published on such a value cannot be published or
  consolidated again until it is given a host name (letters, digits, hyphens and
  dots, with an optional port).
- An application that is not published yet and whose name holds a dot or other
  punctuation gets a different default host than before (`app.v2` gave
  `app.v2.<apps domain>` and now gives `app-v2.<apps domain>`). An application
  that is already published keeps the host it has.
