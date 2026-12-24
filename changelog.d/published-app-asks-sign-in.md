### Security
- **A published application always asks for sign-in.** Assignment is decided for a signed-in person, so a published
  route that had sign-in switched off served anyone without a session. Such a route now asks for sign-in at the access
  proxy, forward-auth, the APISIX edge and on open connections, whatever `require_auth` it has stored, and then admits
  only the people assigned to its application. The route API answers 400 to `require_auth: false` on a published route,
  publishing again writes it on, and the console no longer offers the switch there. A route no publish made keeps its
  setting.
- On the access API, System Health names each published route still stored with sign-in off.

### Upgrade notes
- **If you switched sign-in off on a published application, anonymous visitors are refused after the upgrade.**
  A browser is sent to sign in, other requests get 401, and signed-in people who are not assigned get 403. List such
  routes before upgrading: run `psql "$DATABASE_URL" -f scripts/sql/published-app-assignment-report.sql` and read the
  rows whose `sign_in_today` is `off`. To keep something public, unpublish the application and make a route by hand
  with `require_auth: false` (with a rule on it if only some paths may be public). Saving or publishing the route
  again clears the System Health finding.
- Save, or publish again, each route the report lists as `off` that stays published. A route whose address was
  changed while sign-in was off has no sign-in return address registered until it is saved, and people cannot sign in
  on it before that.
- With `APISIX_EDGE_ENABLED`, a pool-backed published route that was stored with sign-in off now needs
  `APISIX_FORWARD_AUTH_URI`, as every route that asks for sign-in does. Without it the route is no longer rendered at
  the edge and its host stops answering.
