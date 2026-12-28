### Fixed

- A governance service that hangs no longer holds every request to a route with
  a policy: the check gives up after 10 seconds and the request is refused.
  Audit events, push notifications and the developer playground have a time
  limit too, and the internal service token no longer follows a redirect.
- The developer portal's Go sample sets a time limit.
