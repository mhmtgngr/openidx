### Fixed
- **Published application integrity.** Three actions outside publishing no longer
  silently damage a published application:
  - Enabling BrowZer on a Ziti service no longer deletes a published
    application's route (or one with assignments or restrictions) and replaces it
    with a bare one. It answers 409 and changes nothing. Disabling BrowZer on the
    service, and deleting the Ziti service, are refused the same way.
  - Editing a proxy route no longer re-enables an application an administrator
    disabled. If a published route's application was deleted, saving the route
    creates it again, linked and with nobody assigned.
  - Deleting a published application now removes its route, application,
    assignments and overlay service, instead of leaving the route serving.

### Upgrade notes
- To remove a Ziti service a published application uses, or take BrowZer off it,
  delete the published application first.
- Deleting a published application now unpublishes it. To keep a route serving,
  do not delete the application.
- An application that was deleted before this change left its route serving.
  Delete that route under Proxy Routes.
- Editing a route used to enable its application again. It no longer does:
  to enable one, set `enabled` with `PUT /api/v1/applications/:id`.
