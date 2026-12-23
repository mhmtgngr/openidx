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

| Slice | What | State at `78c6b6c` | Wave |
|---|---|---|---|
| 1 | A published application admits only the people assigned to it; publish targets are judged against the platform's own addresses | Assignment done. Targets are judged at connection; not yet when saved, and not for routes the proxy does not connect itself | 1 |
| 2a | The kill switch ends proxy sessions; only a route's own credential is accepted on an application host; cross-origin writes are refused by default | Done | - |
| 3a (two items) | Method and path rules bind on the built-in proxy; no credential form on an application host | Done | - |
| 0 | BrowZer frozen: image pinned by digest, off by default on new installs, quick-create reports failures, console marks BrowZer routes | Open | 1 |
| 3a | Application hosts get their own handler chain; requests without the session cookie (preflight, XHR) follow the design's table | Open | 1 |
| 4a, 4b, 4c | Application hosts in the lite install, the Helm chart and the production compose | Open | 1 |
| 5 | `__Host-` cookies; the cross-application request barrier, observe then enforce | Default half done (cross-origin writes); barrier open | 2 |
| 3c | Header fidelity: forwarded scheme, the response headers the proxy may touch, `Set-Cookie` filtering, upgrade rules | Open | 2 |
| 2b | Open connections end within 5 seconds of a cut, on every replica | Open | 2 |
| 3b | Limits and streaming: per-request time limit, pooled overlay transport, header and body limits, rate limits | Open | 2 |
| - | Demonstration test (§1.2), evidence rows, guides, advisory record, review of the whole change | Open | 3 |

Order inside `internal/access`: wave 1 lands the handler chain (3a) before
wave 2 builds on it (2b, 3b, 3c, 5). Slices of one wave run in separate git
worktrees and are integrated in the order of the table.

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

After each wave is integrated:

```
GOTOOLCHAIN=go1.26.11 gofmt -l <changed Go files>     # prints nothing
GOTOOLCHAIN=go1.26.11 go build ./... && go vet <changed packages>
make guards
OPENIDX_DB_SUITE_ADMIN_URL=... scripts/db-suite.sh internal/access \
  internal/common/middleware internal/common/config internal/migrations
(cd web/admin-console && npx tsc -b && npm run lint && npx vitest run)
helm lint deployments/helm/openidx   # with the chart's own tests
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
