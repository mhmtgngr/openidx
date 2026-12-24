### Security
- **A route's rule on the request's method or path now decides on routes the access service serves itself.** It was evaluated there with both values empty: an exclusion passed every request and an allow-list refused every request.

### Upgrade notes
- **Read every rule that reads `request.method` or `request.path` before you upgrade.** Find them with `SELECT id, name, from_url, inline_policy FROM proxy_routes WHERE inline_policy ~ 'request\.(method|path)';`. An exclusion now refuses the requests it names, and an allow-list now admits the requests it names, where it used to refuse everything.
- **The target is judged as sent, query string included.** `request.path == "/reports"` no longer matches `/reports?page=2`. Write `request.path matches "^/reports(\?|$)"` to admit both. Path rules are not normalised, so write them against the target as the client sends it.
- **Refusals on the built-in proxy name the method.** A refused request is audited as `proxy_access_denied` with its reason and its method.
- **Forward-auth edges must send the method and target.** The decide request has to carry `X-Forwarded-Method` and `X-Forwarded-Uri`. A rule that reads either one refuses a request that lacks it. Check your edge before you upgrade; the nginx reference configuration sends both.
- **Continuous verification does not judge a rule about the request.** A session on a route with re-verification is no longer revoked by such a rule, and the route's other conditions are still checked.
