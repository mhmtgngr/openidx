### Security
- **A proxy route's absolute timeout now ends its sessions.** The value was stored and shown by the route API and the console, and every application session lasted 12 hours. A session signed in on a route with an `absolute_timeout` (seconds) shorter than 12 hours now ends at that time: the cookie carries that lifetime, the next request is refused and open connections are closed. `0` sets no timeout of the route's own, and no route lengthens a session past 12 hours.

### Upgrade notes
- **Users of a route whose absolute timeout is below 12 hours (43200) sign in again when it is reached.** Check the value on your routes before upgrading. It applies to sessions signed in after the upgrade, or after the value is changed: a session that already exists keeps the end it was given, at most 12 hours. To apply it at once, revoke the sessions.
