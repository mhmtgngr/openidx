### Security
- **A route's rule on the request's path can no longer be passed by writing the path another way.** `/%61dmin`, `//admin` or `/api/../admin` was judged as written while the application served the path it decodes to. On a route whose rule reads `request.path`, such a request is now refused with 403 and the code `ambiguous_path`, on the built-in proxy and under forward-auth.

### Upgrade notes
- On routes whose rule reads `request.path`, requests whose path has a `.` or `..` segment, `//`, a backslash, `%5C`, `%2F`, `%00`, `;` or `%3B`, an encoded letter, digit, `-`, `.`, `_` or `~`, an encoded `%` followed by two hex digits, or a malformed escape now get 403. Find the routes with `SELECT id, name, from_url FROM proxy_routes WHERE inline_policy ~ 'request\.path';`. A client or application that sends such paths (for example `;jsessionid=` in URLs, or `%2F` in an identifier) stops working on those routes. Query strings and routes without a path rule are not affected.
