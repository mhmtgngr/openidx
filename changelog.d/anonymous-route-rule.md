### Security
- **A route's inline policy now binds on routes that ask for no sign-in.** With `require_auth` off, a rule on the path, the method or anything else was never read, so a path the console showed as denied was forwarded. It is now judged on every request the proxy would forward, on the built-in proxy and under forward-auth, and on a CORS preflight forwarded without a session.

### Upgrade notes
- **List the routes whose rule starts to decide before you upgrade:** `SELECT id, name, from_url, inline_policy FROM proxy_routes WHERE enabled AND inline_policy <> '' AND require_auth = false;` The upgrade sets every existing route's `cors_preflight_mode` to `refuse`; before you set one to `forward` afterwards, check its rule against the next points.
- With no one signed in there is no user and no role. A rule that needs either now refuses every such request with 403; it does not send anyone to sign in. Turn `require_auth` on, or remove the person from the rule.
- On a route with `cors_preflight_mode` `forward`, a rule that needs a person refuses every preflight, so cross-origin calls stop. Set the mode to `proxy` (the access service answers the preflight itself) or remove the person from the rule.
- The built-in proxy judges a preflight on the method it asks for, and forwards one with no session under such a rule with only the headers a browser's preflight carries. Under forward-auth it is judged as `OPTIONS`.
