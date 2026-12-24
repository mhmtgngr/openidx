### Fixed
- **A route made or edited through the route API can sign people in.** Only publishing put the host's return address (`https://<host>/access/.auth/callback`) on the `access-proxy` OAuth client, so `/oauth/authorize` refused the sign-in of a route made with create, update, quick create or bulk. Saving an enabled route with `require_auth` now registers it. Deleting or moving a route leaves the address registered.

### Upgrade notes
- A route already stored gets its address the next time it is saved. Nothing is registered at upgrade.
