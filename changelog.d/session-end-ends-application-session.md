### Security
- **Ending a session ends the application session.** An application session on the access proxy now ends, and its open connections close within 5 seconds, when the OpenIDX sign-in it came from is ended: revoking a session on the Sessions page or a user's profile, signing out of OpenIDX, the concurrent-session limit, a session timeout, a device revoke. The next request is refused with `401`. If the revocation store cannot be read, the answer is `503` and nothing is forwarded. **Revoke all sessions** of a user also writes the user's revocation mark, which ends every application session and stops the access tokens the user holds.
- **Signing out of an application ends its session even when the database is down.** It used to clear the cookie and leave the token working. When the session store cannot be written, sign-out now answers `503` and keeps the cookie, so it can be retried.

### Fixed
- **A long upload is no longer cut as idle.** A request body that is still arriving counts as activity for the route's idle timeout; before, an upload longer than the timeout was cut and the session revoked. A body that stops arriving is still cut.

### Upgrade notes
- **The login session's idle timeout now reaches application sessions.** OpenIDX ends a browser sign-in that has not refreshed a token for the idle timeout (Settings, `security.idle_timeout`, 30 minutes unless set), and using a published application does not refresh it. The application session signed in from it ends at the same time, and the user signs in again. Raise the idle timeout, or set it to `0`, if users work only in published applications for longer than that.
- **An application session opened before the upgrade ends too if its sign-in was already ended** and the revocation marker still exists (24 hours to 30 days, by what ended it).
- **Revoke all sessions now also signs the user out of API clients**: access tokens issued before it are refused by `/oauth/userinfo` and introspection.
