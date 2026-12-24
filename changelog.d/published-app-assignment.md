### Security
- **A published app opens only to the people assigned to it, on every install.** A route a publish creates has its
  application from the start, with nobody assigned, and assignment binds on it whatever `ACCESS_ASSIGNMENT_ENFORCE`
  says: at the access proxy, forward-auth, the clientless sign-in, the Ziti dial policy and on open connections. A
  published route with no enabled application admits nobody, and a request whose application cannot be looked up is
  answered 503 instead of being decided by the route's roles and groups. The consent step of
  `/oauth/authorize/v2` issues no code when it cannot read the stored request to check the client. Before, such a route was open to signed-in
  users of the organization who were not assigned. The flag keeps its meaning for every other route and application.
- On the access API, System Health names each published route that nobody is assigned to.

### Fixed
- **A published app's launcher tile keeps its description and landing page.** A publish that cannot write its
  application answers 500 and changes nothing, where it used to leave the host with a route and no application.

### Upgrade notes
- **Assign people before you upgrade.** This applies to every install, with `ACCESS_ASSIGNMENT_ENFORCE` off too: a
  published app that nobody is assigned to is refused to everyone from the upgrade until an administrator assigns
  it. List your published apps and who is assigned to each, before upgrading (read only):
  `psql "$DATABASE_URL" -f scripts/sql/published-app-assignment-report.sql`. Rows with no people, no groups and no
  roles are listed first. An observe window (`ENFORCEMENT_OBSERVE_UNTIL`) does not keep them open.
- For a published app, the assignment and the application's access conditions decide. The route's `allowed_roles`
  and `allowed_groups` no longer narrow it, with the flag off as under enforcement before. With the flag off the
  route's own device-trust, country and risk conditions keep binding, beside the application's.
- With `ZITI_PER_ORG_ATTRIBUTES` on, the organization-wide Dial policy (`openidx-orgdial-<service>`) is removed for a
  published route, and under `ACCESS_ASSIGNMENT_ENFORCE` for any route with an application.
- Migration 272 (`published_route_application`) adds `proxy_routes.requires_application` and gives each route the
  publish paths made an application, if it has none, with nobody assigned. The route's own groups and roles carry
  over: see `docs/runbooks/enforce-rollout.md`, "Migration 272".
- A route whose application is disabled or deleted is closed; before, it was open.
- A service account admitted to a published app is refused (`service_token_route_needs_a_person`).
