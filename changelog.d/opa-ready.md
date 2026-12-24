### Added
- `OPA_AUTHZ_MODE=observe` logs what the OPA policy would refuse and refuses
  nothing. The Helm chart sets both switches from `config.opaAuthz`
  (`off`, `observe`, `enforce`), and Compose reads them from `.env`.

### Fixed
- With OPA in the request path, every request was refused, an administrator's
  included: the policy returned its deny reasons in a form the services cannot
  read (#980).
- With OPA in the request path, signed-in users can use the application
  catalogue, their organizations and policy evaluation; identity providers can
  use the SCIM server; and service-account keys count as signed in. The policy
  refused all of them (#980).
- A service with OPA enforcing waits at start for a decision, not for OPA's
  `/health`, which also answers when no policy is loaded. The Compose stack has
  the same health check.
