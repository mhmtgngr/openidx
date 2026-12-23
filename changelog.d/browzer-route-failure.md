### Fixed
- **Enabling BrowZer on a service answers an error when its route cannot be
  written.** `POST /api/v1/access/ziti/browzer/services/{id}/enable` used to
  answer success after a failed route insert, and the old route had already
  been deleted, so the service could be left with no route at all. A request
  with a path or a domain now writes its route and the replaced route in one
  transaction, or neither: a failed write answers `500` (or `409` when another
  route holds the host), the previous route is kept, and the service's role
  attributes that the request added are restored on the controller. A service
  with no record in this organization answers `404` before the controller is
  touched. A request with neither a path nor a domain is unchanged.

  Upgrade note: scripts that call this endpoint may now get `500` or `404` where
  they got `200` without a route.
