### Security
- **A proxy session that names no organization opens no route.** The proxy
  held a session to the organization of the route it was presented on only when
  the stored session named one; one that named none was accepted on any
  organization's route, by the proxy, the forward-auth check and the
  justification form. It is now refused like a session of another
  organization: a page load is sent to sign in, an API call gets 401.

### Upgrade notes
- Sign-in writes the organization into the session. A session written by an
  older release that did not is refused, and that person signs in to the
  application once more. Such sessions expire within 12 hours of the upgrade in
  any case.
