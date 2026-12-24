### Security
- **A user's access cut by any path also ends their application sessions at the access proxy.** The kill switch ends the user's sessions on published applications, and the proxy reads the user's revocation on every request: a session that revocation reaches is refused with `401` and its cookie is cleared. A request whose revocation state cannot be read is answered `503` and is not forwarded. The kill switch result reports `proxy_sessions_revoked`.

### Upgrade notes
- **Application sessions opened before the upgrade end at the user's next request, if the user's access was cut in the last seven days.** That covers a disable, a removed role or group, a password change and sign-out everywhere. The user's next request on an application gets `401`, and signing in again restores access. Users whose access was not cut notice nothing.
- **The access proxy needs the revocation Redis to serve signed-in requests.** That is `REDIS_REVOCATION_URL`, or the main Redis when it is unset. While the revocation state cannot be read, a signed-in request to an application is answered `503`.
