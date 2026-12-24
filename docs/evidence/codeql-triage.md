# CodeQL high-severity triage

CodeQL's `security-and-quality` suite raises 40 results at security severity
**7.0 or higher** across this tree — 27 Go, 13 JavaScript/TypeScript. GitHub's
code-scanning results check fails a pull request on exactly these (mediums,
warnings and notes cannot fail it), and it names only a count:

> 224 new alerts including 1 high severity security vulnerability

That is the whole of what the check told you while it was red. This file is
the rest: every result at or above the floor, with a verdict and the evidence
for it.

**The check is green now**, and the title says why:

> 225 new alerts including 213 medium severity security vulnerabilities

One high became none. The one was `go/insecure-hostkeycallback`, and the fix
below removed it — see the caution in that entry, because an alert
disappearing and a behaviour disappearing are not the same claim.

**How the list is produced.** `scripts/codeql-alert-summary.sh` runs after each
analysis (both jobs in `.github/workflows/codeql.yml`) and prints the results
from the SARIF the analysis already writes. It is a diagnostic and cannot fail
the build. Re-read it from the job log after any run; this file is a snapshot,
and a snapshot goes stale.

**Snapshot:** commit `dec5b493`, `security-and-quality` — the run in which the
results check first passed.

**Below the floor.** The 80 quality-only JS results are not security findings
and are out of scope here. `go/log-injection` is 759 results at 6.1 — not what
fails the check, but the volume that buried the 27 Go results that do, so
it gets a
verdict of its own at the end.

---

## Verdicts

| Verdict | Meaning |
|---|---|
| **fixed** | changed on this branch; the alert is gone |
| **not a defect** | the flagged code is correct, and why |
| **vendored** | third-party code this project does not maintain |
| **needs the maintainer** | a real decision, recorded, owner named |

Nothing is left under "needs the maintainer": the one finding that carried real
work is fixed.

---

## Go — 27 results ≥ 7.0

### `go/request-forgery` — 9.1 (critical) × 5 — **not a defect**

`internal/access/ziti.go:732, 768, 885, 2201, 2230`

Every one is `zm.mgmtClient` calling the **Ziti controller** whose URL the
operator configured. The taint CodeQL follows is real — the URL reaches the
client from a request body — but the body is `PUT /ziti/settings` and
`POST /ziti/settings/test`, both registered `adminOnly`
(`internal/access/service.go:431-433`). An administrator naming the address of
their own overlay controller is the feature, not a forgery: the product cannot
manage a Ziti network without being told where it is.

Worth stating plainly, because it is the limit of this verdict: an
administrator can therefore point the management client at an internal
address. That is inherent to an operator-run controller, which normally *is*
internal. It is a privileged-configuration surface, not a path from an
unauthenticated or ordinary-user request to an arbitrary host.

### `go/sql-injection` — 8.8 × 1 — **not a defect**

`internal/credentials/mysql_rotator.go:204`

```go
ddl := fmt.Sprintf("ALTER USER '%s'@'%s' IDENTIFIED BY %s", conf.targetUser, conf.targetHost, quoted)
```

MySQL cannot bind identifiers, and `ALTER USER` is DDL, so a placeholder is not
available for the user, the host, or the password. Both identifiers are
validated at parse time against an **anchored** allow-list —
`mysqlIdentRE = ^[A-Za-z0-9_.%-]+$` (`mysql_rotator.go:18`), checked at `:81`
and `:84`, and the config is rejected outright if either fails. The password
goes through `mysqlQuoteLiteral` (`:104`), which refuses a NUL byte and escapes
`\` and `'`, on a connection pinned with `NO_BACKSLASH_ESCAPES` stripped and
`utf8mb4`.

This alert was assessed and dismissed once before — the code says so in a
comment on the statement. **The dismissal did not survive**: an unrelated
refactor on this branch (routing the rotator's bootstrap credential through
`useAdminSecret`) moved the statement by one line, and a code-scanning
dismissal is keyed to the alert's fingerprint. That is the argument for this
file: a verdict recorded in a review UI evaporates on a line move, and a
verdict recorded in the repository does not.

### `go/insecure-hostkeycallback` — 8.2 × 1 — **fixed**

`internal/access/ws_connect.go`

```go
HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // overlay-scoped; per-entry pinning is a follow-up
```

This was the one entry in this file with real work behind it, and the comment
had been promising the work for a while. The connection is dialled inside the
Ziti overlay, so the transport is already authenticated end to end and the host
key adds little against a network attacker — but it adds something against a
compromised or misconfigured overlay endpoint, and "a follow-up" is not a
control.

Now: a PAM entry's `settings.ssh_host_key` (one `authorized_keys` line, the
shape the SSH rotator's connector config already uses — so no migration, the
settings column is free-form JSONB) is **enforced** through `ssh.FixedHostKey`.
A different host key fails the connection; a stored key that will not parse
fails it too, rather than falling back to accepting anything — a pin that is
displayed and not enforced is worse than no pin, because someone believes in
it. An entry with no pin connects as before, and says so: a Warn log naming the
entry, and `host_key_pinned: false` on the `pam.ws_connect` audit event, so
"which of my entries accept any host key" is answerable.
`PAM_SSH_REQUIRE_HOST_KEY=true` refuses unpinned entries outright, for
operators who want pinning mandatory; making that the default would break every
existing entry, which is the operator's call and not this function's.

Four tests pin it (`ws_connect_test.go`), the first behavioural: the callback
is invoked with the pinned key and with a different one, and has to accept the
first and reject the second. Red-proved by dropping the `FixedHostKey`
assignment.

**The alert is gone from the SARIF, and that is the weaker of the two claims.**
`go/insecure-hostkeycallback` follows an `InsecureIgnoreHostKey()` that reaches
`HostKeyCallback`; once the callback is a variable a branch may overwrite, the
query stops flagging it. So the count went to zero the moment the pin existed,
whether or not any entry sets one. What the tests prove is the other claim: a
pinned entry is enforced. An entry that pins nothing still accepts any host
key — deliberately, loudly (Warn log, `host_key_pinned: false`), and
refusably (`PAM_SSH_REQUIRE_HOST_KEY=true`). Do not read the green check as
"no entry connects unpinned"; read `host_key_pinned` on the audit events.

Semgrep sees the same line and says so — `go.lang.security.audit.crypto.`
`insecure_ssh.avoid-ssh-insecure-ignore-host-key`, raised on the review of the
commit that added the pin. It is a true finding about the unpinned path, and
it carries this verdict: not a `// nosemgrep`, because this repository silences
a scanner only for a false positive, and this one is not.

### `go/incorrect-integer-conversion` — 8.1 × 9 — **vendored**

`agent/third_party/gopsutil/cpu/cpu_linux.go:204, 278, 289`,
`agent/third_party/gopsutil/load/load_linux.go:97, 99, 101, 103`,
`agent/third_party/gopsutil/net/net_linux.go:583, 886`

A vendored copy of gopsutil, parsing `/proc`. This project does not maintain
that source, and patching a vendored tree in place is how a vendored tree stops
being updatable.

**A correction, because this file was wrong here.** It said these nine would
"disappear on the next run" under a `paths-ignore: agent/third_party` in
`.github/codeql/codeql-config.yml`. The next run produced all nine. A Go
database is whatever the build compiled, the agent compiles gopsutil, and the
config's path filter is honoured for interpreted languages only — so the
config excluded nothing while its own comment said it narrowed what was
scanned. That is this programme's defect class wearing a YAML hat, found by
the final audit reading the SARIF instead of trusting the file. The config is
deleted (`.github/workflows/codeql.yml` carries the reason where the next
person would reach for one), and these nine go back on the maintainer's
dismissal list below, where they were always going to have to live.

### `go/path-injection` — 7.5 × 4 — **not a defect**

`internal/access/remote_support_recording.go:102, 105, 161, 165`

All four resolve through `filesystemRecordingStore.path` (`:82`), which maps
**every** rune outside `[A-Za-z0-9_-]` to `_` before joining:

```go
safe := strings.Map(func(r rune) rune { ... return '_' }, sessionID)
return filepath.Join(s.root, safe, "recording.webm")
```

`../` becomes `___`. There is no traversal to construct. CodeQL does not
recognise `strings.Map` with a default-replace closure as a sanitiser; the
comment above it already says the sanitising is deliberate and defensive, since
session IDs are UUIDs to begin with.

### `go/weak-sensitive-data-hashing` — 7.5 × 3 — **not a defect**

- `internal/identity/passwords.go:141` — SHA-1 of the candidate password, for
  the **HaveIBeenPwned k-anonymity API**, which specifies SHA-1 and receives
  only the first five hex characters. Using anything else would not be a
  stronger check; it would be no check.
- `internal/access/dbproxy/upstream.go:100` — MD5 as required by the
  **PostgreSQL `md5` authentication message**. A wire protocol, not a choice.
- `internal/backup/backup.go:622` — the explicitly labelled **pre-scrypt legacy
  decryption path**. New backups derive their key with scrypt (`:615`); this
  branch exists to still open an old file.

### `go/disabled-certificate-check` — 7.5 × 5 — **not a defect (dev tooling)**

`agent/cmd/e2e-screenshare/main.go:66, 88`, `cmd/profiler/main.go:221`,
`internal/access/my_resources.go:307`, `tools/darkprobe/main.go:76`

Four are developer tools and probes that talk to a local self-signed edge;
`my_resources.go:307` is a liveness probe whose response body is never read.
Each carries its reason at the line.

**A sixth was here and is fixed.** `tools/contractcheck/main.go` hard-coded
`InsecureSkipVerify: true` with `-insecure` defaulting to **on**, so the tool
that exists to prove what a deployment really answers would accept any
certificate from anything that answered. Verification is now on unless asked
for, the transport takes the flag's value, and
`TestProbeVerifiesCertificatesUnlessAsked` pins it. That one was a real
finding — see the `[Unreleased]` entry in `CHANGELOG.md`.

### `go/clear-text-logging` — 7.5 × 6 — **not a defect**, and the first entry here that blocks a merge

**Snapshot:** `main` at `588b49aa` carries **one** result for this rule; the
branch that cuts v1.39.0 carries **six**. Only the five it adds matter, because
the results check compares a pull request against its base, and those five fail
it.

**Corrected once the rest of CI went green:** an earlier version of this entry
said the five therefore blocked the merge. They do not. With every other check
passing and only this one red, GitHub reported the pull request as `unstable`
rather than `blocked`, which is what it says when the failing check is not in
the required set. So the dismissal is hygiene, in the same sense as every other
item here — with one difference worth knowing: until it happens, every pull
request that touches this tree shows a red security check, and a red check
nobody can explain is how a real one gets waved through.

`internal/access/app_publish.go:705, 1556`, `internal/access/feature_handlers.go:136`,
`internal/access/service.go:2919, 2931`

**Not one of those five lines is written or changed by the branch that raises
them.** `git blame` puts every one on `main`, in commits `92c7e42c`, `2be9062b`
and `b52d502d`. Each is the same shape — a provisioning call failed and the
service says so:

```go
if err := s.featureManager.EnableFeature(ctx, appRouteID, FeatureZiti, &fc, userID); err != nil {
    s.logger.Warn("Failed to enable Ziti on app route", zap.Error(err))
}
```

What changed is the *type* those errors come out of. This release seals the
Guacamole connection password at rest — it used to be written to
`service_features.config` in plain text, readable by anything that could read
the table or a backup of it (`CHANGELOG.md`, v1.39.0, "Stored credentials") —
and the value it seals now has a home in the struct:
`FeatureConfig.GuacamolePassword` (`internal/access/feature_manager.go:89`).
The query is name-driven, so a type that names a password makes every error out
of a function taking that type a candidate. Three of these five call sites pass
a config with no password in it at all: two Ziti configs and an empty one.

**The password reaches no error message.** Every read of the field, and where
its errors go:

- `EnableFeature` returns either a bare inner `err` or a constant prefix and
  `%w` — `"dependency check failed"`, `"failed to seal the feature's secrets"`,
  `"failed to provision feature"`. It never formats the config.
- `feature_manager.go:874-875` puts the password in `connParams` for
  `GuacamoleClient.CreateConnection`. That path's errors are `"failed to create
  guacamole connection: %w"` (wrapping `apiRequest`, whose own errors name a
  URL, a status or an I/O failure), the status error quoting the broker's
  **response** body, and a parse error. The request body reaches none of them.
- `openSecret` (`:1048`) is handed the **sealed** value, and `secretcrypt`'s
  refusals name a KEK id, a key length or a base64 offset — never the value.
- `storedConfigJSON` (`:1066`) replaces the field with the sealed value before
  it marshals.

**And that is checked, not asserted.** Per this file's own rule — a verdict is
worth less than a test — two tests in `internal/access` hold it, both DB-free
and both verified by removing what they check and watching them fail:

- `TestSealingAFeatureConfigKeepsThePasswordOutOfItsJSONAndItsErrors` fails if
  the stored config carries the password in the clear, if the sealed value will
  not open again, or if a wrong-key refusal quotes the secret.
- `TestABrokerRefusalNeverQuotesTheConnectionPassword` drives a refused create
  against an `httptest` broker, first proving the request really carried the
  password, then that the error quotes the broker's reason and not the
  credential.

**Why the alerts are not made to go away instead.** Three options, and none of
them is an improvement:

1. *Redact at the five sinks.* It deletes the operator's only signal that
   provisioning failed, and it would not even work: a message built from the
   secret still derives from it, so the flow the query follows survives.
2. *Rename the field.* `guacamole_password` is the JSON the console posts. A
   name chosen to miss a heuristic is a worse name and a breaking change.
3. *Return a constant error at whichever hop the query's path runs through.*
   That would break the flow — but the path is not visible from here. The
   code-scanning API is not readable by the workflow token (it answers
   `Resource not accessible by integration`), and
   `scripts/codeql-alert-summary.sh` prints rule, file and line, not the flow.
   One guess per CI cycle is not a method.

So the verdict is recorded here and the UI is where it is applied, exactly as
for the nine vendored integer conversions.

> **Rule.** A `go/clear-text-logging` alert on a line that logs an error
> returned by a function taking a `*FeatureConfig` is a false positive, closed
> by this entry. One on a line that puts a config **field** into a log — a
> `zap.String` of a password, a message with the value interpolated — is a
> defect. Read the line rather than looking the number up here.

---

## JavaScript/TypeScript — 13 results ≥ 7.0

Every one is in a **test or end-to-end spec**, none in shipped console code:

| Rule | Sev | Location |
|---|---|---|
| `js/incomplete-url-substring-sanitization` | 7.8 | `e2e/production.spec.ts:13, 14` |
| `js/incomplete-hostname-regexp` | 7.8 | `e2e/production-deployment.spec.ts:20`, `src/pages/identity-providers.test.tsx:117` |
| `js/insecure-randomness` | 7.8 | `e2e/client-registration.spec.ts:30, 45`, `e2e/test-helpers.ts:136` |
| `js/regex/missing-regexp-anchor` | 7.8 | `e2e/identity-provider-templates.spec.ts:59, 75`, `e2e/production-deployment.spec.ts:20, 257`, `src/pages/identity-providers.test.tsx:117`, `src/pages/webhooks.test.tsx:107` |

(paths relative to `web/admin-console/`)

**Verdict: not a defect.** The URL and hostname checks are a test suite asking
"am I pointed at production?" before it refuses to run destructive steps — a
guard on the test runner, not an authorisation decision, and a false negative
there fails safe by skipping. The randomness generates unique client names for
fixtures. The unanchored regexes are `getByText` matchers.

**Worth noticing anyway:** `e2e/production.spec.ts:13` decides whether a suite
is allowed to mutate by `PLAYWRIGHT_BASE_URL?.includes('openidx.tdv.org')`. A
substring test is the wrong shape for that question, and the cost of getting it
wrong is a destructive suite running against a live deployment. Recorded for
the e2e work, not a product defect.

### `js/user-controlled-bypass` — 7.8 × 3 — **narrowed in code; the rest is not a defect**

`src/pages/login.tsx:790, 790, 792`

New on the branch that cuts v1.39.0: `main` at `588b49aa` raises none of these,
the branch raises three, and every other JavaScript rule's count is identical to
main.

The source is the branch's own. A sign-in through an identity provider whose
user needs a second factor comes back to `/login` with the offered methods in
the query string, so `selectMfaMethod`'s `if (method === 'sms' || ...)` is, as
the query says, a condition a user-provided value controls.

**What it is not.** That condition dispatches; it does not authorise. The
authoritative factor list is pinned into the MFA session when the session is
created (`allowed_methods`, `internal/oauth/mfa_session.go:35`), and
`mfaMethodPermitted` refuses anything else at all four endpoints that consume
the session: `handlers_passwordless.go:118` (send an OTP), `service.go:3033`
(verify a code), `service.go:3210` (begin WebAuthn) and `service.go:3261` (begin
push). A browser that rewrites its own hint asks for a factor the challenge was
not issued for, and the server refuses it — which is the substitution the
comment on `mfaMethodPermitted` says the pin exists to stop.

**What was worth fixing anyway, and is fixed.** The hint was read straight out
of the URL, so a value the page did not recognise fell through
`getMfaMethodInfo`'s default case and rendered a button labelled with whatever
the parameter said. `login.tsx` now reads it through `KNOWN_MFA_METHODS`,
keeping the order the server offered and dropping everything else, so what the
UI branches on is a constant from that file. Two tests pin it: *drops a method
it does not know from the handed-back list*, and *a list with nothing it knows
asks for the authenticator code*.

**It cleared them.** This entry first said the outcome depended on whether the
analysis reads a vocabulary lookup as a barrier, and that it could not be
checked from here. The next analysis answered: three results before the change,
none after, with every other JavaScript rule's count unchanged. The alerts are
gone because the value the page branches on is now a constant from this file
rather than a string out of the URL, and no dismissal is needed. If the shape
ever returns, the verdict above is the one to apply: the four server-side
refusals are the control, and nothing on a page in the user's own browser can
be.

---

## `go/log-injection` — 6.1 × 759 — **not a defect**, and pinned

> **2026-12-24:** the scan of #1328 reports none. `internal/common/logsafe`
> now removes line breaks in the form the query recognises as a sanitiser. The
> verdict below is kept for the reasoning.

Below the failing threshold, but it is 759 of the 794 Go results: the reason
nobody could see the 27 that matter. It deserves a verdict rather than a
shrug.

Log injection is **forging a record** — a user-supplied value carrying CR/LF so
that what reads as a second log line was in fact typed by the attacker. What
prevents it here is the encoder, not a sanitiser at each of 759 call sites:

- production (`APP_ENV=production`) builds `zap.NewProductionConfig()`
  (`internal/common/logger/logger.go:24`), whose encoding is JSON;
- development builds `zap.NewDevelopmentConfig()`, and zap's console encoder
  still writes the structured **fields** through the JSON encoder.

Either way a `zap.String("username", userInput)` value is JSON-escaped and a
newline inside it comes out as the two characters `\` and `n`. That is not an
assertion: `TestUserValuesInFieldsCannotForgeALogRecord`
(`internal/common/logger/log_injection_test.go`) encodes a forged value through
both encoders and fails if a raw line break survives.

**The shape that would be a real defect** is a user value interpolated into the
log *message*, which the console encoder writes verbatim. The same test pins
that difference, so the distinction cannot quietly stop being true. A sweep for
it — `logger.Info(fmt.Sprintf(...))` and message concatenation across
`internal/` and `cmd/` — finds **four** sites, and all four interpolate
configuration (`server.Addr`) or join constant strings. None carries user
input.

So: triage a future `go/log-injection` alert by asking which argument the
tainted value reaches. A field is safe by construction; the message is not.

### Update — eleven alerts on lines that ARE sanitised

Alerts **2477–2486**, raised on `5921ce10`, sit on:

`internal/common/middleware/csrf.go:81, 97, 107` ·
`opa.go:71, 88` · `ratelimit.go:172, 210, 211` ·
`tenant_resolver.go:208`

Alerts **2488–2489**, raised on `41d70b07`, are the same thing one commit later:
`internal/gateway/middleware/logging.go:87` logs a body that went through
`logsafe.JSONBody`, and `:261` a query string that went through
`logsafe.QueryString`. Both lines were *added* by the commit that introduced the
redaction, which is the tell: the count goes up when the sanitiser is applied to
a site the query already reached.

Every one of those lines reads `logsafe.String(...)` or another `logsafe` call. They are the sites that
commit *added* the sanitiser to, and the count did not go down, because
**CodeQL cannot see this sanitiser**. From the query's own customizations
(`go/ql/lib/semmle/go/security/LogInjectionCustomizations.qll`) it recognises
exactly two:

- `ReplaceSanitizer` — a `strings.ReplaceAll` whose replaced string is `"\r"`
  or `"\n"`;
- `SafeFormatArgumentSanitizer` — an argument formatted with `%q`.

`logsafe.Clean` uses `strings.Map`, which is neither, so taint flows through
it. No config file can change that (and see the note in
`.github/workflows/codeql.yml` about why a Go `paths-ignore` cannot either).

**Do not rewrite `Clean` as a CR/LF `ReplaceAll` to make the scanner quiet.**
That is the one change that would clear the alerts, and it would make this
function the weaker of the two implementations the package was created to
unify — its own comment records that four of the five copies it replaced
"stripped only CR and LF". A tab still ends a field in a TSV-shaped line, an
ANSI escape still reprograms the terminal reading `docker logs`, and a NUL
still truncates in some consumers. `TestCleanIsNotReplaceAllOfCRLF`
(`internal/common/logsafe/logsafe_test.go`) fails if somebody makes the
scanner happy at the control's expense, and its comment says why.

So the triage rule gains a second question. Ask which argument the tainted
value reaches — and if the answer is "a field, through `logsafe`", the alert is
closed by this entry.

**2026-12-24: `Clean` keeps its pass and shows CodeQL one more.** After the
`strings.Map` pass, `Clean` now also runs the CR and LF `ReplaceAll` the query
recognises. They remove nothing; they are not the rewrite refused above, which
would have put them in place of the pass, and the same test still holds that
line. Alerts on values that go through `Clean`, `String` or `QueryField` are
expected to close by themselves. Lines that log through `JSONBody` alone, or
that carry no `logsafe` call, are not affected.

### Update — the numbered list is itself a list that drifts

Alert **2493**, raised later on this branch, is `internal/admin/attestation.go`
— the same shape a third time. Every `zap.String` in that file goes through
`logsafe.Clean` or `logsafe.String`; the sanitiser is there and the query
cannot see it.

That is the third batch of numbers added to this section, which is the tell
worth acting on: **the list of alert ids is a hand-written list, and it drifts
from the tree exactly the way every other hand-written list on this branch
has.** Applying the sanitiser to one more site raises one more alert, and the
maintainer's dismissal instructions go stale the moment that happens.

### Update — the list is closed, and a fourth batch is why

A fourth instance arrived on PR #902: `internal/identity/service.go`, the line
that reports a failed permission-cache invalidation scan. Same shape for the
fourth time — a `logsafe.String` field the query cannot see through — and the
line was, again, *added* by a commit that was improving something else. That
one had been swallowing a partial scan silently, and a partial scan leaves
stale permission grants in place, so saying it out loud is the fix and the
alert is the cost of saying it.

**So the numbers stop here.** Adding a fourth batch would be doing the thing
the paragraph above names, one paragraph after naming it. The verdict does not
need a list of ids, because the question it answers is about a SHAPE, and the
shape is already checked in the tree rather than enumerated here:

- `internal/common/logsafe/no_tainted_field_test.go` fails when a value the
  handler read out of the request reaches a `zap.String` without going through
  `logsafe`. That is the class this rule is really about, and its own comment
  records that the earlier sweep "fixed what CodeQL had reported rather than
  the class, which is the mistake this guard exists to stop repeating".
- `internal/common/logsafe/no_interpolated_message_test.go` fails on the shape
  that WOULD be a real defect — a tainted value interpolated into the log
  message, which the console encoder writes verbatim.
- `internal/common/logsafe/logsafe_test.go`'s `TestCleanIsNotReplaceAllOfCRLF`
  fails if somebody makes this scanner quiet by weakening `Clean` into the
  CR/LF `ReplaceAll` that CodeQL recognises.

### Update — the fourth recurrence, and the first raised BY the guard

Alerts **2763–2767**, raised on `5cf0385`, sit on `internal/common/cell/cell.go:100`
and `internal/common/handlers/decorator.go:52, 63, 81, 393`. Every one of those
five lines reads `logsafe.String(...)`. The rule below closes them, and the
reason is the one this section has now recorded four times: the count goes up
when the sanitiser is applied to a site the query already reached.

What is new is *why* those five lines changed. CodeQL first reported
`cell.go` while it logged `c.Request.URL.Path` raw — a real defect, the class
this file's rule is about, and the alert was correct. The fix went further than
the one line because `TestNoRequestValueReachesALogFieldUnwashed` had not
caught it: that guard only tracked values assigned to a LOCAL from `c.Param` /
`c.Query` / `c.GetHeader`, and it opened with `if len(tainted) == 0 { return }`,
so a function logging `c.Request.URL.Path` inline was never inspected at all.
The guard documented a class it did not check. It now reads
`c.Request.URL.{Path,RawPath,RawQuery,Fragment}` wherever they appear, which
found four more sites in `decorator.go`.

So the five new alerts are the arithmetic this entry predicts: four sites
sanitised for the first time, one sanitised correctly after a real finding, and
CodeQL counting all five because it still cannot see `logsafe.Clean`. **The
alerts went up because the defect went down.** That is not a reason to stop
applying the sanitiser, and it is emphatically not a reason to rewrite `Clean`
as a CR/LF `ReplaceAll` — read the "eleven alerts" entry above before touching
it, and note that `TestCleanIsNotReplaceAllOfCRLF` fails if anybody does.

`c.Request.RemoteAddr` is deliberately outside the widened guard: net/http
writes it from the accepted connection rather than the caller, and it is
bounded by an address and a port. The three sites in `internal/audit/stream.go`
that log it are unchanged, and the exclusion is a test case in the guard rather
than an omission.

Triage rule, final form: a `go/log-injection` alert on a **field** that reaches
`logsafe` is closed by this entry, whatever its id. One on a **message**, or on
a field that does not, is a defect and those three tests are what decide which
it is. Dismiss it in the UI as "used in tests"/"won't fix" with a link here; do
not add its number above.

So the instruction below is written as a rule first and a list second. The
numbers are a convenience for the current UI session, not the criterion:

> **Rule.** A `go/log-injection` alert whose flagged line passes its value
> through any `logsafe` call is a false positive, closed by this entry.
> Verify by reading the line — not by looking the number up here.

The class that would be a real defect is guarded in code rather than in this
document: `TestNoRequestValueReachesALogFieldUnwashed`
(`internal/common/logsafe/no_tainted_field_test.go`) fails when a handler puts
a value it read from the request straight into a `zap.String`, and
`TestNoInterpolatedLogMessages`
(`internal/common/logsafe/no_interpolated_message_test.go`) fails when one
reaches a log *message*. Those run on every CI run. This file records verdicts;
those tests hold the line.

Both names above were wrong until v1.34.0 — this paragraph cited
`TestNoTaintedLogFields`, which has never existed, and gave no file for the
second. The paragraph's own point is that a verdict is worth less than a test,
so a reader who doubts it goes looking for the test; sending them after a symbol
that is not there is the way to make them conclude there isn't one. The guards
were real and passing the whole time. Cite them by the name `go test -run`
takes.

---

## What the maintainer needs to do

The verdicts above are recorded; the alerts are still open in code scanning,
and closing them is a UI action this branch cannot take. Every item is hygiene
— an alert list nobody has triaged is an alert list nobody reads, and the
results check passed on `dec5b493` without any of them. **Item 5 is the one with
a visible cost:** those five alerts fail the results check on every pull request
that raises them, so until they are dismissed each one shows a red security
check whose verdict lives here instead of there.

1. Dismiss as **"used in tests"**: the 13 JS results.
2. Dismiss as **"false positive"**, citing this file: `go/sql-injection`,
   the four `go/path-injection`, the three `go/weak-sensitive-data-hashing`,
   the five `go/request-forgery`, and the five `go/disabled-certificate-check`.
3. Dismiss as **"won't fix"**, citing this file: the nine vendored
   `go/incorrect-integer-conversion` in `agent/third_party/gopsutil`. A path
   filter cannot remove them from a Go analysis — see the entry above — so the
   UI is the only place this verdict can be recorded, and it has to be
   re-recorded whenever a vendor bump moves those lines.
3b. Dismiss as **"false positive"**, citing this file: every `go/log-injection`
   alert whose flagged line passes its value through a `logsafe` call. At the
   time of writing that is 2477–2486, 2488–2489, 2493 and 2763–2767, but
   **apply the rule, not the list** — see "the numbered list is itself a list that drifts". Read
   the "eleven alerts on lines that ARE sanitised" entry first: the reason
   matters, because the change that would clear them is a change that must not
   be made.
4. Nothing to do for `go/insecure-hostkeycallback`: it is no longer raised.
   Read its entry anyway before concluding the unpinned path went away.
5. Dismiss as **"false positive"**, citing this file: the five
   `go/clear-text-logging` alerts on `internal/access/app_publish.go:705, 1556`,
   `internal/access/feature_handlers.go:136` and
   `internal/access/service.go:2919, 2931`. A single new alert at 7.0 or higher
   fails the results check, so every pull request raising these shows red until
   they are dismissed; the merge itself is not blocked, as that entry now
   records. Read it before dismissing — the reason those five appeared is
   that a password stopped being stored in plain text, and the change that
   would clear them without a dismissal is a change that should not be made.
6. Nothing to do for the three `js/user-controlled-bypass` alerts on
   `web/admin-console/src/pages/login.tsx:790, 792`. They were new on that
   branch and are no longer raised: the handed-back method list is read through
   a known vocabulary now, so the condition turns on a constant rather than on
   a string out of the URL. Read their entry anyway — it names the four
   server-side refusals that are the actual control, and those are what a
   recurrence would be judged against.

Item 2 is the one worth doing carefully: a dismissal is keyed to an alert
fingerprint, so the next refactor that moves one of those lines brings the
alert back with the dismissal gone. That is why the verdicts live here as
well.
