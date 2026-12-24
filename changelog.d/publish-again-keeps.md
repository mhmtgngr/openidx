### Fixed
- **Publishing an application again keeps what was set on it.** It updates the application's route in place: the
  people and groups assigned to it and the route's roles, device trust, countries, risk score and other settings
  stay. On a new host the same route moves there. Before, the route and the application were deleted and made again,
  with nobody assigned and no restrictions. The answer says whether the app was published or updated, and how many
  remain assigned.
- **A publish no longer takes over a host another route serves.** It answers 409 and names the route. Consolidating
  an application answers 409 when it would delete a route with assignments or restrictions.
- **Consolidating does not open an application through a public path.** The route that now serves the whole host
  requires sign-in when it was a per-path route or any merged route did.

### Upgrade notes
- Migration 276 (`published_app_route`) adds `proxy_routes.published_app_id` and links the routes already published
  to their applications where exactly one can claim them. A route it does not link (the application's record was
  deleted, two records name the same host, or both the route's name and description were edited) is treated as
  someone else's: publishing onto its host answers 409. Delete that route first, after noting who is assigned to it.
