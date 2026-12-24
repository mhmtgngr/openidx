### Changed
- **A route cannot be saved at a host it can never serve as an application.**
  Creating or changing a route (create, update, quick create, bulk) now answers
  400 `from_url_refused` when `from_url` names one of OpenIDX's own hosts or an
  internal name (a single label, an IP address, `*.svc`, `*.cluster.local`,
  `*.localhost`, `*.localdomain`, or the access service's own name). Such a
  route was saved and silently not treated as an application host.
- **Publishing refuses the same hosts.** publish-app, publish and consolidate
  answer the same 400 for such a public host, where they reported success for
  an application nobody could open. The host an application is already
  published on keeps publishing.

### Upgrade notes
- Routes already stored keep working and can be edited while their host does
  not change. A script that creates a route at such a name now gets 400; give
  the route a dotted name of its own.
