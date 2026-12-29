### Fixed

- Changing the hostname or port of a PAM entry reached over OpenZiti now moves
  the overlay service to the new target. When the controller cannot be updated
  the change is refused and the entry stays as it was. The same holds for the
  entry of a proxy route whose remote host or port changes. A save that somebody
  else's change of address, or of Ziti reach, overtook is refused with 409.
- The Integrity Doctor no longer lists a PAM entry's service, a service created
  on the Ziti services page or one an MCP server dials as an orphan, so its
  "tear down service" repair is not offered for them.
- A launch of a PAM entry on the overlay that has no intercept port is refused
  (`ziti_intercept_unassigned`) instead of connecting the broker to the target
  directly.
- The browser SSH terminal now enforces a host key pinned as a `known_hosts`
  line (`settings.host-key`), as sessions with command rules do. A pin it cannot
  read, or one marked `@revoked` or `@cert-authority`, refuses the session.
- The Ziti reconciler now also starts when OpenZiti is first connected from the
  admin settings, not only when it connects at boot.
- Removing a Ziti service no longer removes the policies of another service whose
  name ends the same way.
- The broker Compose overlay and the Helm chart now pass
  `GUACAMOLE_ZITI_PUBLIC_URL` (`pamBroker.zitiPublicUrl`) to the access service.
  It is empty by default.
