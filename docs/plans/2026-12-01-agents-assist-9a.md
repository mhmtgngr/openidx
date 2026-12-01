# 9a — "Yeniden denetle" (re-check) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A person whose device fails posture can press "Yeniden denetle" and see the verdict from the device's next report, without a new agent release.

**Architecture:** Agents already run every check and report every 30 s (`baselinePollInterval`, `internal/access/agent_api.go`). The diagnosis answer gains `reported_at` (the device's `last_report_at`); the console button records the current `reported_at` and re-asks `/my/diagnose` every 5 s until a newer report arrives (≤ 60 s), then shows that verdict.

**Tech Stack:** Go (gin, pgx), React + TanStack Query + vitest, i18n en/tr.

**Spec:** `docs/plans/2026-12-01-agents-assist-design.md` (section 1, revised 2026-12-01).

## Global Constraints

- No agent change, no new endpoint, no fleet command.
- The button appears only when a cause is `POSTURE_FAIL` and the answer names a device (`agent_id`).
- Timestamps compared are server timestamps only (`reported_at` vs `reported_at`); the browser clock is never compared with them.
- en and tr strings for every new text.
- Commits signed off (`git commit -s`).

## Review Focus

1. A device that never reports again: the wait ends at 60 s with a plain message, never polls forever — test in Task 2.
2. The component unmounts mid-wait: no further requests — test in Task 2.
3. A device with no `last_report_at` (NULL): `reported_at` omitted, the button still works and the first report counts as newer — test in Task 2.
4. A newer report that is still failing: the new verdict is shown (not "fixed") — test in Task 2.
5. Pressing the general "Check again" button during the wait cancels the wait — test in Task 2.

---

### Task 1: `reported_at` in the diagnosis answer

**Files:**
- Modify: `internal/access/my_diagnose.go` (type `MyDiagnosis`, `myDiagnosisFor`)
- Test: `internal/access/my_diagnose_testdb_test.go` (`TestMyDiagnose`)

**Interfaces:**
- Produces: `MyDiagnosis.ReportedAt *time.Time` with JSON `reported_at,omitempty` — the picked device's `LastReportAt`.

- [ ] **Step 1: failing test** — in `TestMyDiagnose`, after the default-device check: `out.ReportedAt` is non-nil and within 2 minutes of `time.Now()` (ada-new reported 1 minute ago); for the no-device case `out.ReportedAt == nil`.
- [ ] **Step 2:** `TEST_POSTGRES_DSN=… go test ./internal/access -run TestMyDiagnose -count=1` → FAIL (field missing / nil).
- [ ] **Step 3:** add the field; set `out.ReportedAt = device.LastReportAt` where `out.AgentID` is set.
- [ ] **Step 4:** same command → PASS.
- [ ] **Step 5:** commit `feat(access): the diagnosis says when the device last reported (9a)`.

### Task 2: the console button

**Files:**
- Modify: `web/admin-console/src/components/why-cant-i-connect.tsx`
- Modify: `web/admin-console/src/i18n/locales/en.ts`, `tr.ts` (`diagnose.recheck.*`)
- Test: `web/admin-console/src/components/why-cant-i-connect.test.tsx`

**Interfaces:**
- Consumes: `reported_at?: string` on `MyDiagnosis` (Task 1).
- Produces: exported constants `RECHECK_POLL_MS = 5_000`, `RECHECK_LIMIT_MS = 60_000`.

Strings (en / tr):
- `diagnose.recheck.button`: "Check my device again" / "Cihazımı yeniden denetle"
- `diagnose.recheck.waiting`: "Your device is being checked again. This takes up to half a minute." / "Cihazınız yeniden denetleniyor. Bu en fazla yarım dakika sürer."
- `diagnose.recheck.noReport`: "Your device has not reported yet. Make sure it is on and connected, then try again." / "Cihazınız henüz rapor göndermedi. Açık ve bağlı olduğundan emin olup yeniden deneyin."

- [ ] **Step 1: failing tests** (fake timers):
  - `offers a re-check only for POSTURE_FAIL on a named device` — button present for a `POSTURE_FAIL` verdict with `agent_id`; absent for `TUNNEL_DOWN`; absent when `agent_id` missing.
  - `re-check waits for a newer report and shows its verdict` — first answer `POSTURE_FAIL`, `reported_at: T0`; press; next answers `reported_at: T0` (still waiting text shown), then `reported_at: T1 > T0` healthy → healthy text shown, polling stops (call count fixed after more time passes).
  - `a newer report that still fails is shown as it is` — newer answer still `POSTURE_FAIL` → cause shown, waiting text gone.
  - `gives up after a minute` — answers never newer; after `RECHECK_LIMIT_MS` the `noReport` text shows and no further calls.
  - `a device with no report time takes its first report` — first answer without `reported_at`; any answer with `reported_at` ends the wait.
  - `unmounting stops the wait` — unmount mid-wait; no further calls.
  - `pressing Check again cancels the wait`.
- [ ] **Step 2:** `npx vitest run src/components/why-cant-i-connect.test.tsx` → the new tests FAIL.
- [ ] **Step 3:** implement: state `recheck: { since?: string; startedAt: number } | null`; an effect while `recheck` is set calls `/my/diagnose` with the same `agent_id` every `RECHECK_POLL_MS` (timer chain, cleared on unmount / reset), compares `reported_at` with `since` as `Date.parse` values (absent `since` = any report is newer), on newer stores the answer as the shown result and clears `recheck`; after `RECHECK_LIMIT_MS` clears it and shows `noReport`. The general button clears `recheck`. The re-check button is disabled while waiting.
- [ ] **Step 4:** same command → PASS; `npx tsc --noEmit -p .`; the UI guards (`scripts/check-*.sh --enforce` as in CI's `ui-safety-guards` job).
- [ ] **Step 5:** commit `feat(console): check my device again, from its next report (9a)`.

### Task 3: changelog

- [ ] `changelog.d/agents-assist-recheck.md` (Added: the re-check, no agent update needed). Run `bash scripts/check-docs-drift.sh`. Commit with Task 2 or alone.
