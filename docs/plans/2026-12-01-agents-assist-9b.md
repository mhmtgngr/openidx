# 9b — Tray: why a connection did not open Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When a connection from the tray's "Connections" menu does not open for a reason the tray has no flow for, the tray shows the server's diagnosis ladder in plain words, and for a failed security check offers to wait for the device's next report.

**Architecture:** The server's single-target answer (`POST /my/diagnose/target`) gains `reported_at`. `desktoppam` gets two calls (`DiagnoseTarget`, `DiagnoseDevice`). The tray words the ladder from its own en/tr catalogue of cause codes and stage names (pure, tested); a server-side test keeps that catalogue complete. The Windows glue calls them from `offerWayThrough`'s default branch.

**Tech Stack:** Go (agent module `agent/`, root module for the server), Windows systray + MessageBox.

**Spec:** `docs/plans/2026-12-01-agents-assist-design.md`, section 2 (and section 1 for the re-check).

## Global Constraints

- Only the tray's own words reach a message box: cause titles/actions and stage names from the tray catalogue, plus the entry's name. Never a server-supplied sentence.
- The tray asks about its own device: `agent_id` = the enrolled agent id.
- The re-check waits for a report newer than `reported_at` (server times only), polling every 5 s, at most 60 s, as in 9a.
- Re-check is offered only when a cause is `POSTURE_FAIL`.
- The tray↔service pipe stays read-only; everything goes to the server with the person's own token.
- en and tr for every string. Commits signed off.

## Review Focus

1. The diagnosis call itself fails (offline, 401, 404 for a place no longer on the map): the person still gets today's message (`desktoppam.UserMessage(err)`) — test in Task 2/3.
2. A cause code this build has no words for: a generic line, never the raw code — test in Task 3.
3. A ladder where nothing fails (the place is fine now): say so and suggest trying again — test in Task 3.
4. The re-check times out: plain "has not reported yet" text, no loop — test in Task 3 (`waitForReport`).
5. A sign-in / fresh-MFA / justify / request-access refusal keeps today's flow; the diagnosis appears only for the rest — test in Task 4 (`wantsDiagnosis`).

---

### Task 1: `reported_at` in the single-target answer (server)

**Files:** `internal/access/my_diagnose_target.go` (single-target `gin.H`), test `internal/access/my_diagnose_target_testdb_test.go` (`TestDiagnoseTarget`).

- [ ] Failing test: a single-target answer for a device that reported 1 minute ago has `reported_at` within 30 s–2 min of now.
- [ ] Add `"reported_at": out.ReportedAt` next to `"agent_id"`.
- [ ] `go test ./internal/access -run TestDiagnoseTarget` green; commit `feat(access): the target diagnosis says when the device last reported (9b)`.

### Task 2: `desktoppam.DiagnoseTarget` and `DiagnoseDevice`

**Files:** `agent/internal/desktoppam/diagnose.go`, test `agent/internal/desktoppam/diagnose_test.go` (httptest server).

**Interfaces (produces):**
```go
type Rung struct { Stage, State string; Causes []string }
type Diagnosis struct {
    Name       string     // target.name ("" for a device-only answer)
    Ladder     []Rung     // verdict.ladder
    Causes     []string   // verdict.causes[].code, in order
    Healthy    bool       // verdict.healthy
    ReportedAt *time.Time // reported_at
}
func DiagnoseTarget(ctx context.Context, serverURL, token, entryID, agentID string) (*Diagnosis, error) // POST /api/v1/access/my/diagnose/target {"target":"pam:"+entryID,"agent_id":agentID}
func DiagnoseDevice(ctx context.Context, serverURL, token, agentID string) (*Diagnosis, error)          // POST /api/v1/access/my/diagnose {"agent_id":agentID}
```
- [ ] Failing tests: request path/body/bearer as above; JSON mapped (ladder, causes order, healthy, reported_at, name); 404 and 401 come back as errors (`ErrNotSignedIn` for 401, via the existing `refusalFrom`/`classify`).
- [ ] Implement with the existing `doJSON`.
- [ ] `cd agent && go test ./internal/desktoppam/` green; commit.

### Task 3: tray wording and the wait (pure, cross-platform)

**Files:** `agent/internal/tray/assist.go`, `agent/internal/tray/assist_causes.go`, tests `agent/internal/tray/assist_test.go`.

**Interfaces (produces):**
```go
type causeWords struct{ Title, Action string }
var causeWordsEN, causeWordsTR map[string]causeWords // key = cause code; every server cause
var stageWordsEN, stageWordsTR map[string]string     // network, agent, tunnel, device_trust, person, entitlement, service
func diagnosisText(s *strs, causes map[string]causeWords, stages map[string]string, d *desktoppam.Diagnosis) string
func offersRecheck(d *desktoppam.Diagnosis) bool // any cause == "POSTURE_FAIL"
func waitForReport(ctx context.Context, since *time.Time, every, limit time.Duration,
    poll func(context.Context) (*desktoppam.Diagnosis, error)) (*desktoppam.Diagnosis, error) // errReportTimeout after limit
```
Text shape (one line per rung, then the first failing cause):
```
<name>
✓ Network
✓ Device agent
✗ Device security
– Your account   (skipped)
...

<cause title>
<cause action>
```
`pass` ✓, `fail` ✗, `skipped`/`unknown` –, `advisory` ! . A healthy ladder: a line from `strs.DiagNothingWrong`. Unknown code: `strs.DiagUnknownTitle` / `DiagUnknownAction`.

Words: copy en/tr from the console's `diagnose.cause.<CODE>.{title,action}` (`web/admin-console/src/i18n/locales/{en,tr}.ts`) so the two surfaces say the same thing.

New `strs` fields (en / tr): `DiagNothingWrong` ("Nothing is wrong with this connection now. Try again." / "Bu bağlantıda şu an bir sorun görünmüyor. Yeniden deneyin."), `DiagUnknownTitle` / `DiagUnknownAction` (console's `diagnose.cause.UNKNOWN`), `RecheckAsk` ("Fix the item above, then choose Yes: the tray waits up to a minute for your device's next check and tells you the result." / "Yukarıdaki eksiği giderin, sonra Evet'i seçin: tepsi cihazınızın bir sonraki denetimini en fazla bir dakika bekler ve sonucu söyler."), `RecheckNoReport` (9a's `noReport` text), `RecheckFixed` ("Your device passes its checks now. Click the connection again." / "Cihazınız artık denetimleri geçiyor. Bağlantıya yeniden tıklayın.").

- [ ] Failing tests: `diagnosisText` for a ladder with fail at device_trust + POSTURE_FAIL (marks, order, title/action words, entry name first); unknown code → unknown words, raw code absent; healthy → `DiagNothingWrong`; tr table gives Turkish. `offersRecheck` true only with POSTURE_FAIL. `waitForReport`: returns the first answer whose `ReportedAt` is after `since` (nil `since` = any non-nil); keeps polling on older; returns `errReportTimeout` after `limit`; returns the poll's error at once on error; honours ctx cancel. Use small durations.
- [ ] Implement.
- [ ] `cd agent && go test ./internal/tray/` green (Linux runs these: no build tag on the new files); commit.

### Task 4: catalogue completeness (server-side test) + Windows glue

**Files:** `internal/diagnose/diagnose_test.go` (new `TestEveryCauseHasWordsInTheTray`), `agent/internal/tray/tray_windows.go` (`offerWayThrough` default branch), `agent/internal/tray/refusal.go` (`wantsDiagnosis`), tests `refusal_test.go`.

- [ ] Failing test `TestEveryCauseHasWordsInTheTray`: reads `../../agent/internal/tray/assist_causes.go`; for every `AllCauses()` code, both `causeWordsEN` and `causeWordsTR` blocks contain `"<CODE>": {`; for every `diagnose.Stages()` value both stage maps contain `"<stage>":`. (Make it pass by completing the catalogue.)
- [ ] `wantsDiagnosis(err error) bool` = `refusalActionFor(err) == actionTell`; failing test for each typed error → false, a `*desktoppam.Refusal` → true.
- [ ] In `offerWayThrough`'s default branch: if the tray knows its agent id, call `DiagnoseTarget` (20 s); on error fall back to `tell(desktoppam.UserMessage(err))`; else if `offersRecheck` → `ask(text + "\n\n" + RecheckAsk)` and on Yes `waitForReport` (5 s / 60 s) with `DiagnoseDevice`, then `tell` `RecheckFixed` / `diagnosisText` of the new answer / `RecheckNoReport`; otherwise `tell(text)`.
- [ ] `go test ./internal/diagnose/ && cd agent && go test ./internal/tray/ ./internal/desktoppam/ && GOOS=windows go vet ./internal/tray/` green; commit; changelog `changelog.d/tray-why-not-open.md`.
