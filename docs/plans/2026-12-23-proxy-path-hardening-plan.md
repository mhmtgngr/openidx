# Proxy path hardening: implementation plan for Aşama 0

*Written 2026-12-23 against `claude/zen-turing-56aa5v` at `78c6b6c`, by an AI
session. The design is
[2026-12-22-tarayici-erisim-katmani-design.md](2026-12-22-tarayici-erisim-katmani-design.md);
the decision is [ADR 0005](../adr/0005-web-access-through-the-identity-aware-proxy.md).
On 2026-12-23 the maintainer (@mhmtgngr) delegated the choices of this work
package to the session. Each delegated choice is listed in §3 and stays subject
to the maintainer's review when the work is merged.*

## Özet (TR)

- **Hedef:** tasarımın Aşama 0'ı (dilim 0-5) kod olarak tamamlanır: bugünkü
  vekil yolu, web uygulamalarına kurulumsuz ve güvenli tek giriş olacak
  sağlamlığa gelir.
- **Hazır tanımı (§1):** her dilim iki yönlü testle dalda; tek bir otomatik
  gösterim testi "yayınla, atanan girer, atanmayan giremez, acil kesme 5
  saniyede keser, istek engeli zorlar" zincirini kanıtlar; deponun denetimleri
  yerelde yeşil.
- **Kapsam dışı:** on gerçek uygulamalık uyumluluk kümesi (çalışan bir kurulum
  ve sahibin seçimi gerekir), bağımsız sızma testi (karar 9), Aşama 1
  (dilim 6-9).

## 1. Definition of ready

The work package is ready when all of the following hold on the branch.

1. Every slice in §2 is implemented and has two-sided tests: for each
   behaviour, one test for the allowed case and one for the refused case.
2. One automated demonstration test covers the Aşama 0 demonstration of the
   design: an application is published; the assigned person opens it; a signed-in
   person who is not assigned is refused; the kill switch ends the session and
   an open connection within 5 seconds; a cookie-carrying request from another
   application's page is refused in enforce mode.
3. The repository's gates pass locally: the pinned `gofmt`, `go build ./...`,
   `go vet`, `make guards`, `scripts/db-suite.sh` for every touched package, the
   console's type check, lint and tests, and `helm lint` with the chart's tests.
4. Each changed behaviour has a changelog fragment with upgrade notes, and the
   documents that describe it say what the code does:
   `docs/evidence/display-equals-enforcement.md`, the maturity table, the
   publishing guide and the runbooks.

Not part of ready, and not claimed: the compatibility set of ten real
applications, a measured time-to-first-application, a penetration test, and
anything in Aşama 1.

## 2. Slices

Slice numbers, behaviour and acceptance lines are the design's (section
"Dilimler"). The acceptance line of the design is the test list of the slice.

| Slice | What |
|---|---|
| 0 | BrowZer frozen: image pinned by digest, off by default on new installs, quick-create reports failures, console marks BrowZer routes |
| 1 | A published application admits only the people assigned to it; publish targets are judged against the platform's own addresses, when saved and at connection |
| 2a | The kill switch ends proxy sessions; only a route's own credential is accepted on an application host; cross-origin writes are refused by default |
| 2b | Open connections end within 5 seconds of a cut, on every replica |
| 3a | Application hosts get their own handler chain; requests without the session cookie (preflight, XHR) follow the design's table; method and path rules bind on the built-in proxy; no credential form on an application host |
| 3b | Limits and streaming: idle I/O bound, pooled overlay transport, header and body limits, rate limits |
| 3c | Header fidelity: forwarded scheme, the response headers the proxy may touch, `Set-Cookie` filtering, upgrade rules |
| 4a, 4b, 4c | Application hosts in the lite install, the Helm chart and the production compose |
| 5 | `__Host-` cookies; the cross-application request barrier, observe then enforce |
| - | Demonstration test (§1.2), evidence rows, guides, advisory record, review of the whole change |

Order inside `internal/access`: the handler chain (3a) lands before the slices
that build on it (2b, 3b, 3c, 5). Slices that do not depend on each other are
written in separate git worktrees and integrated one at a time.

## 3. Delegated choices

The design's open decisions that this package needs, each taken as the design
recommends. Decisions 7, 9 and 10 are not needed here and stay open.

| Decision | Choice |
|---|---|
| 3, what is loaded in the browser | (a) nothing |
| 4, browser extension | (a) the trial waits for the end of Aşama 1 |
| 5, default of a published application | (a) assigned people only, a property of the route |
| 6, host names and certificates | (a) a sub-domain per application under a registered domain separate from the OpenIDX origin, with the operator's wildcard certificate; (c) stays possible per application |
| 8, order against the 2026-12-14 plan | (a) those slices follow Aşama 1 |
| 11, the name "Kapı" | (b) a working name; the product says "application publishing" |

Choices the slices and the review of the whole change needed, which the design
does not settle. Each was taken on the safe side and each is the maintainer's
to overturn.

| Subject | Choice | Cost |
|---|---|---|
| Browser port | 443 is the only supported port of an application host | An install that serves applications on another port must put an edge on 443 |
| Sign-in across organizations | A person of another organization than the route's gets no session at the callback | A person who belongs to two organizations signs in to each separately |
| Scheme of the sign-in return address | From the route for a route stored as `https://`; from the request (TLS, then a trusted `X-Forwarded-Proto`) for a route stored as `http://` | A route stored as `http://` behind an untrusted edge cannot complete sign-in |
| Publishing onto a host another route holds | Refused, never merged | The operator removes or renames the other route first |
| Request barrier | Observe by default; enforce is a setting | Until enforce is set, a cookie-carrying cross-application request is recorded, not refused |
| Targets and hosts of a route | The route API refuses OpenIDX's own hosts, internal service names and platform addresses; a target whose address cannot be judged is not saved | A route to a platform service needs `PUBLISH_PLATFORM_HOSTS` reviewed, and a lookup outage blocks saving |
| A platform host whose lookup fails | Refused as unverifiable for 30 seconds, then judged by name only | A short DNS outage delays a legitimate publish |
| Assignment on a published route | Binds on every install, whatever `ACCESS_ASSIGNMENT_ENFORCE` says; with the flag off the route's own device, country and risk conditions bind beside the application's | An install with the flag off refuses everyone on a published application nobody is assigned to; `scripts/sql/published-app-assignment-report.sql` lists them before the upgrade |
| A name under the apps domain that no route serves | 404 on every path, from the access service; the edges refuse no application path | The access service's own paths are no longer reachable under the apps domain |
| A path rule | Refuses a request whose path has another spelling (encoded unreserved characters, dot segments, empty segments, backslash, `%2f`, `%00`, `;`) | Applications that use such paths cannot sit behind a path rule |
| Headers toward the application | Every client `X-Forwarded-*`, `Forwarded`, identity and client-certificate header is removed, in hyphen and underscore spelling, before the proxy sets its own | An application that read a client-supplied forwarding header stops seeing it |
| Sign-in on a published application | Always asked, whatever `require_auth` the route has stored; the route API refuses switching it off | Something that must be public is a hand-made route, not a published application |
| Sign-in return address of the access proxy | An answer, a code or an error, goes only to the access proxy's callback on one of OpenIDX's own hosts or on the host of an enabled route of the person's organization | An address left on the client by a route that is disabled or gone signs nobody in |
| A route without sign-in | Its inline rule is judged with no person; a rule that reads a person refuses | An anonymous route whose rule names a role refuses everyone until the rule is changed |
| Deleting a published application | Unpublishes it: routes, tile and assignments go with it | The delete is no longer a way to keep the route |
| Public host of a publish | A host name with an optional port and nothing else; with none given, one plain label built from the application's name | A stored value with a path or other characters must be corrected before the application is published again |
| A session that names no organization | Not a session of any route | A person signed in to an application by an older release signs in once more |
| Ending a session | Every way of ending a login session ends the application sessions made from it and their open connections; use through the proxy counts as use of the login session; the concurrent-session limit reaches application sessions | A sign-in ended by the idle or absolute timeout of the session policy takes its application sessions with it |
| Unfinished answers | An answer the application does not finish breaks the client's connection | A client sees an error where it saw a truncated 200 |

## 4. Rules for every slice

- Tests first, two-sided, and run against a real PostgreSQL where the code reads
  the database. A test that skips for a missing environment is not a test run.
- No new setting unless the slice's text names one. Deployment slices (4a-4c)
  may add the deployment values an application host needs (host pattern,
  certificate, limits) and document each.
- No site-specific value in the product tree. Tests use `example.com` and
  `*.example.test`.
- A slice changes only what its text says. A defect found on the way is
  reported, not fixed in passing.
- Every commit is signed off (`git commit -s`). One changelog fragment per
  slice under `changelog.d/`, with upgrade notes for anything an operator will
  notice.
- `internal/access/`, `internal/migrations/` and `internal/common/` are
  security-critical: the pull request that carries this work needs the
  maintainer's review and is not merged by an AI session.

## 5. Verification

After slices are integrated:

```
GOTOOLCHAIN=go1.26.11 gofmt -l <changed Go files>     # prints nothing
GOTOOLCHAIN=go1.26.11 go build ./... && go vet <changed packages>
make guards
OPENIDX_DB_SUITE_ADMIN_URL=... scripts/db-suite.sh internal/access \
  internal/common/middleware internal/common/config internal/migrations \
  internal/oauth internal/revocation internal/governance internal/admin \
  internal/identity
(cd web/admin-console && npx tsc -b && npm run lint && npx vitest run)
helm lint deployments/kubernetes/helm/openidx   # and scripts/check-chart-*.test.sh
```

Then one review of the whole change against the acceptance lines, by a reviewer
that did not write it, and a fix pass for what it finds.

## 6. Out of scope

- Aşama 1: the proxy's overlay identity and origin-dark routes (slice 6), the
  publish wizard (7), the vendor's web session (8), the presence window (9).
- Route-specific machine credentials, DBSC, the browser helper, the agent lane
  (the design's "Yön" table).
- Moving forward-auth (pool-backed) routes onto the built-in proxy. On those
  routes the edge carries the data, so slices 2b, 3c and 5 do not apply there.
- The compatibility set and the measured install times of the Aşama 0 exit
  criteria; both need a running install and the maintainer's choice of
  applications.
