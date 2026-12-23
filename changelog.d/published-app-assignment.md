### Security
- **A published app opens only to the people assigned to it.** A route a publish creates now has its application
  from the start, with nobody assigned, and under enforcement a published route with no enabled application admits
  nobody. Before, such a route was open to every signed-in user of the organization.

### Fixed
- **A published app's launcher tile keeps its description and landing page.** A publish that cannot write its
  application answers 500 and changes nothing, where it used to leave the host with a route and no application.

### Upgrade notes
- Migration 272 (`published_route_application`) adds `proxy_routes.requires_application` and gives each route the
  publish paths made an application, if it has none, with nobody assigned. The route's own groups and roles carry
  over. On an installation that enforces assignment, people who opened such an app without an assignment are refused
  after the upgrade until an administrator assigns them. List the affected apps before upgrading and assign them, or
  use an observe window: see `docs/runbooks/enforce-rollout.md`, "Migration 272".
- A route whose application is disabled or deleted is closed under enforcement; before, it was open.
- Re-publishing an app resets who is assigned to it. Assign the people again after a re-publish.
- A service account admitted to a published app is refused (`service_token_route_needs_a_person`).
