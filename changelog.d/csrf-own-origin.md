### Security
- **A cookie-carrying write through the access proxy must come from the application's own host.** With `CSRF_TRUSTED_DOMAIN` unset, which is the default, a POST, PUT, PATCH or DELETE was accepted from any origin. Another host is now accepted only when `CSRF_TRUSTED_DOMAIN` names it.

### Upgrade notes
- **Default change: a write from another host to a proxied application is refused.** A cookie-carrying POST, PUT, PATCH or DELETE from another host now gets `403 cross-origin request blocked` unless `CSRF_TRUSTED_DOMAIN` names that host. This affects a page of one published application posting to another, and an identity provider on a sibling host posting a SAML response or `form_post` to an application. Set `CSRF_TRUSTED_DOMAIN` on access-service to that host name. A parent domain admits every host under it. Each refusal is logged by access-service as `CSRF: Origin header rejected` with the origin and the host.
