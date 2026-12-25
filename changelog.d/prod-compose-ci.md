### Added

- CI starts the production Compose install with OPA enforcing. It checks that
  registering an application waits for a second factor, what an administrator
  and a person with no role may each do, that OPA's APIs refuse everyone while
  it is down, and that a second run keeps the secrets and the password.

### Documentation

- The production guide says how to turn on the OPA policy check.
