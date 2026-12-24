### Added
- **A request barrier between applications.** A request that carries the
  proxy's session cookie and comes from another origin's page is judged before
  the session is read: only a top-level `GET` navigation, or an origin named in
  the route's `cors_allowed_origins`, gets through. `ACCESS_REQUEST_BARRIER`
  chooses `observe` (the default, records what would be refused) or `enforce`
  (answers `403`). Records are `proxy_request_barrier_would_block` events and
  `openidx_access_request_barrier_total`.

### Changed
- **The proxy's sign-out is a same-origin POST.** `/access/.auth/logout` answers
  a GET with `405` and `Allow: POST`, and a POST from any other origin with
  `403`, so a link or an image on another page can no longer sign a person out.
  A POST from the application's own origin answers `303`.

### Security
- **The sign-in cookies are bound to their host over TLS.** The proxy session
  cookie and the OpenIDX single sign-on cookie are written as
  `__Host-_openidx_proxy_session` and `__Host-openidx_sso`, and only those names
  are read. A page on a sibling host can no longer plant either. Without TLS the
  names are unchanged.
- **An application sign-in completes only in the browser that started it.** The
  proxy sets a short-lived pre-login cookie at `/access/.auth/login`, and the
  callback requires it, so a link to another person's callback signs nobody in.
- **None of OpenIDX's sign-in cookies is forwarded to an application**, whether
  by the proxy or in the forward-auth answer.

### Upgrade notes
- **Everyone is signed out of applications once**, and of OpenIDX's single
  sign-on, on an install served over TLS: the cookie names change and the old
  names are not read. People sign in again; nothing has to be configured.
- A bookmark or a link to `/access/.auth/logout` no longer signs out. An
  application's own "sign out" control must send a same-origin `POST`.
- During a rolling upgrade, replicas of the old and the new version do not read
  each other's cookies or sign-ins, so a sign-in in that window may have to be
  repeated.
- A sign-in completes on the host it was started on. An edge that sends the
  login and the callback of one application under different host names, or that
  reports a different `X-Forwarded-Proto` for them or for forward-auth, will be
  answered `400` at the callback or asked to sign in again.
- The request barrier starts in `observe`. A write from another origin is still
  refused, as before. New: a `POST` from an origin listed in a route's
  `cors_allowed_origins` now reaches the application, and so does a write the
  browser marks `Sec-Fetch-Site: none`; review that list. Before switching to
  `enforce`, add to it every origin that must call the application, including
  hosts admitted only by `CSRF_TRUSTED_DOMAIN`
  (`docs/runbooks/enforce-rollout.md`).
