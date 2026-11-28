# Connect Assistant 6b — the diagnosis ladder: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** For a place on the person's map (or a whole folder of them), the server walks a fixed ladder — network, agent, tunnel, device trust, person, entitlement, service side — and says which rung fails first, what each rung found, and who can fix it.

**Architecture:** `internal/diagnose` gains rungs (`Stage`), four server-side causes and a ladder computed inside `Evaluate`; it stays database-free. `internal/access` gathers per-target evidence (grant, approval, moderator, fresh MFA, credential presence, a cached port probe) for a `pam:` node and serves `POST /my/diagnose/target` for one node or one folder of the caller's map. Device rungs are evaluated once per request; target rungs once per target.

**Tech Stack:** Go; existing `stepup.Gate`, `pamgrant.Holds` (via `pamEntryAllowed`), `myDiagnosis`, `assistMap`, `connectassist.Resolve`; console locale files for wording.

**Spec:** `docs/plans/2026-11-28-baglan-asistani-design.md` — "Sistematik teşhis zinciri", the cause list in "Yeni araçlar", "Güvenlik" (port-probe row), slice 6b. Builds on 6a (`docs/plans/2026-11-28-connect-assistant-6a.md`).

## Global Constraints

- Rung order is fixed: `network`, `agent`, `tunnel`, `device_trust`, `person`, `entitlement`, `service`. The model never reorders or skips one (no model in this slice at all).
- Rung status is one of `pass`, `fail`, `skipped`, `unknown`. Every rung after the first `fail` is `skipped`. A rung with no evidence is `unknown`, never `pass`.
- `Verdict.Causes` ordering by rank is unchanged (existing callers and tests depend on it); the ladder is a new field.
- New cause codes, append-only: `APPROVAL_REQUIRED`, `MODERATOR_REQUIRED`, `TARGET_PORT_CLOSED`, `CREDENTIAL_MISSING`. Each has en + tr wording (`TestEveryCauseHasWordsInTheConsole`).
- A target the caller cannot see answers exactly like one that does not exist (`404 {"error":"no such destination"}`).
- Port probe: only for a `pam:` node on the caller's map with `reach_mode = 'direct'`, TCP connect with a **2 s** timeout from the access service, result cached **5 minutes** per `host:port`, at most **20 probes per user per 10 minutes**; over the limit the rung reads `unknown`. No probe for `ziti` reach (the address is not dialable from here).
- Folder requests evaluate at most **50** targets; more → the first 50 by name plus `"truncated": true`.
- Test addresses: RFC 5737 only. Commits signed off; trailer `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.

## Review Focus

1. A device with no fresh bundle and no live record: rungs network/agent/tunnel are `unknown`, and the ladder still evaluates entitlement for the target (unknown is not fail).
2. Two failing rungs (tunnel down and not assigned): the tunnel rung is the first fail, entitlement is `skipped`, but `NOT_ASSIGNED` is still in `Causes`.
3. An admin caller: entitlement passes without a grant (admins bypass, as in `connectPamEntry`), approval is not required for them.
4. A website-type PAM entry: no credential or port rung finding (there is nothing to dial or inject).
5. The probe limit is per user, not global: one person hitting it does not make another person's rung `unknown`.

---

### Task 1: Rungs, new causes and the ladder in `internal/diagnose`

**Files:**
- Modify: `internal/diagnose/causes.go`, `internal/diagnose/engine.go`
- Test: `internal/diagnose/ladder_test.go`

**Interfaces:**
- Produces:
  ```go
  type Stage string
  const (StageNetwork Stage = "network"; StageAgent = "agent"; StageTunnel = "tunnel";
         StageDeviceTrust = "device_trust"; StagePerson = "person"; StageEntitlement = "entitlement"; StageService = "service")
  func Stages() []Stage // in ladder order
  type StageState string // "pass" | "fail" | "skipped" | "unknown"
  type Rung struct { Stage Stage `json:"stage"`; State StageState `json:"state"`; Causes []string `json:"causes,omitempty"` }
  // Verdict gains:  Ladder []Rung `json:"ladder"`
  func StageOf(code string) Stage
  const (CauseApprovalRequired = "APPROVAL_REQUIRED"; CauseModeratorRequired = "MODERATOR_REQUIRED";
         CauseTargetPortClosed = "TARGET_PORT_CLOSED"; CauseCredentialMissing = "CREDENTIAL_MISSING")
  // AccessFacts gains: ApprovalRequired, ModeratorRequired bool
  // ServiceFacts gains: CredentialMissing bool; PortOpen *bool (nil = not probed)
  ```

Stage of every cause:

| Stage | Causes |
|---|---|
| network | `CLOCK_SKEW`, `DNS_FAIL`, `TLS_INTERCEPTED`, `PROXY_BLOCK`, `NETWORK_BLOCKED`, `SERVER_ERROR` |
| agent | `NO_DEVICE`, `NOT_ENROLLED`, `AUTH_INVALID`, `SERVICE_NOT_RUNNING`, `DEVICE_OFFLINE`, `IDENTITY_EXPIRED`, `AGENT_OUTDATED` |
| tunnel | `TUNNEL_NOT_INSTALLED`, `TUNNEL_DOWN`, `DNS_INTERCEPTED` |
| device_trust | `DEVICE_REVOKED`, `DEVICE_SUSPENDED`, `DEVICE_PENDING`, `POSTURE_FAIL` |
| person | `STEPUP_REQUIRED` |
| entitlement | `NOT_ASSIGNED`, `APPROVAL_REQUIRED`, `MODERATOR_REQUIRED` |
| service | `SERVICE_NO_TERMINATOR`, `POLICY_GAP`, `TARGET_PORT_CLOSED`, `CREDENTIAL_MISSING` |
| (none — not a rung) | `UNKNOWN` |

Catalog entries (rank, fixes): `APPROVAL_REQUIRED` {53, `request_access`/needs_approval}; `MODERATOR_REQUIRED` {54, new fix `wait_for_moderator`/user_action}; `TARGET_PORT_CLOSED` {62, new fix `fix_target_service`/needs_approval}; `CREDENTIAL_MISSING` {63, new fix `set_entry_credential`/needs_approval}.

Engine rules added: `Access.ApprovalRequired` → `APPROVAL_REQUIRED` and `Access.ModeratorRequired` → `MODERATOR_REQUIRED`, both only when `Assigned`; `Service.CredentialMissing` → `CREDENTIAL_MISSING`; `Service.PortOpen != nil && !*PortOpen` → `TARGET_PORT_CLOSED`; the service rules stay gated on `Access == nil || Access.Assigned`. `Healthy` keeps its meaning.

Which evidence makes a rung judged (otherwise `unknown` when it has no cause):

| Stage | Judged when |
|---|---|
| network | a fresh bundle is present |
| agent | `Device != nil` (server record), or a fresh bundle |
| tunnel | a fresh bundle, or `Device.Live` with a non-empty `TunnelState` |
| device_trust | `Device != nil` and (`Compliant != nil` or `Access != nil && !Access.DeviceTrustRequired`) |
| person | `Access != nil` |
| entitlement | `Access != nil` |
| service | `Service != nil` |

A rung with any cause is `fail`; judged with none is `pass`; after the first `fail` every later rung is `skipped` (its causes still listed on the rung). `NO_DEVICE` counts as judged-and-failed for agent.

- [ ] **Step 1: Write the failing tests** in `ladder_test.go`:

```go
TestStagesOrder                    // Stages() == [network agent tunnel device_trust person entitlement service]
TestEveryCauseHasAStage            // every AllCauses() code except UNKNOWN has StageOf != ""
TestLadderAllPass                  // fresh clean bundle, active live compliant device, Access{Assigned}, Service{Exists,HasTerminator,DialAllowed,PortOpen:&true} → 7 × pass, Healthy
TestLadderFirstFailThenSkipped     // bundle TUNNEL_DOWN + Access{Assigned:false} → tunnel fail, device_trust..service skipped; Causes contain TUNNEL_DOWN and NOT_ASSIGNED
TestLadderOfflineDevice            // Device{Active, Live:false}, no bundle, Access{Assigned} → network unknown, agent fail (DEVICE_OFFLINE), rest skipped
TestLadderUnknownWithoutEvidence   // Device{Active, Live:true, TunnelState:""}, no bundle, Access{Assigned} → network unknown, agent pass, tunnel unknown, person pass, entitlement pass, service unknown
TestLadderApprovalAndModerator     // Access{Assigned, ApprovalRequired, ModeratorRequired} → entitlement fail with both codes
TestLadderServiceFindings          // Service{Exists,HasTerminator,DialAllowed, CredentialMissing:true, PortOpen:&false} → service fail [TARGET_PORT_CLOSED CREDENTIAL_MISSING]
TestLadderNotAssignedHidesService  // Access{Assigned:false}, Service{CredentialMissing:true} → no CREDENTIAL_MISSING cause
TestCausesOrderUnchanged           // an existing multi-cause case keeps its rank order (copy one case from diagnose_test.go)
```

- [ ] **Step 2: Run** `go test ./internal/diagnose -run 'Ladder|Stage|CausesOrder'` — expected: build failure (`Stages` undefined).
- [ ] **Step 3: Implement** the types, catalog entries, `StageOf` (map from the table), the engine rules and the ladder.
- [ ] **Step 4: Run** `go test ./internal/diagnose` — expected: the new tests pass; `TestEveryCauseHasWordsInTheConsole` FAILS for the four new codes (wording is Task 2).
- [ ] **Step 5:** No commit yet — the census test is red until Task 2; Tasks 1 and 2 share one commit.

### Task 2: Wording

**Files:**
- Modify: `web/admin-console/src/i18n/locales/en.ts`, `web/admin-console/src/i18n/locales/tr.ts` (inside `diagnose: { … cause: { … } }`, same shape as `POSTURE_FAIL`)

Copy (title / action):

| Code | en | tr |
|---|---|---|
| APPROVAL_REQUIRED | This connection needs approval before each session. / Ask for access; the session can start once an approver says yes. | Bu bağlantı her oturumdan önce onay istiyor. / Erişim isteyin; onaylayan kabul edince oturum başlayabilir. |
| MODERATOR_REQUIRED | A moderator has to join this session. / Start the session and wait; it opens when a moderator joins. | Bu oturuma bir gözetmenin katılması gerekiyor. / Oturumu başlatıp bekleyin; gözetmen katılınca açılır. |
| TARGET_PORT_CLOSED | The server is not accepting this kind of connection right now. / Tell IT: the remote access service on that server is off or blocked by its own firewall. | Sunucu şu an bu tür bağlantıyı kabul etmiyor. / BT'ye bildirin: o sunucudaki uzak erişim hizmeti kapalı ya da sunucunun kendi güvenlik duvarı engelliyor. |
| CREDENTIAL_MISSING | No sign-in details are set up for this connection. / Tell IT; they add the account this connection signs in with. | Bu bağlantı için oturum açma bilgisi tanımlı değil. / BT'ye bildirin; bu bağlantının kullanacağı hesabı onlar ekler. |

Rung names go under `diagnose.stage.<stage>`: en Network / Agent / Tunnel / Device trust / You / Access / The server; tr Ağ / Ajan / Tünel / Cihaz güveni / Kimlik / Yetki / Sunucu tarafı.

- [ ] **Step 1:** Add the entries.
- [ ] **Step 2: Run** `go test ./internal/diagnose` — expected: PASS (including the census test). `cd web/admin-console && npx tsc -b` — expected: no errors (symlink `node_modules` from the main checkout if this is a worktree).
- [ ] **Step 3: Commit** Tasks 1+2: `feat(diagnose): a fixed ladder of rungs and four server-side causes`.

### Task 3: Per-target evidence for a PAM node

**Files:**
- Create: `internal/access/target_evidence.go`
- Test: `internal/access/target_evidence_testdb_test.go` (reuses `newAssistService`, `assistContext` and the 6a fixture)

**Interfaces:**
- Consumes: `pamEntryAllowed`, `s.pamCallerIsAdmin`, `externalid.IsExternal`, `stepup.Gate`, `stepup.MaxAge`, `stepUpCaller`, `s.stepUpMode`, `diagnose.AccessFacts`, `diagnose.ServiceFacts`.
- Produces:
  ```go
  // targetEvidence gathers what the ladder needs about one pam: node the caller
  // can see. ok=false means the id is not a PAM node this function handles.
  func (s *Service) targetEvidence(c *gin.Context, orgID, userID, nodeID string) (acc *diagnose.AccessFacts, svc *diagnose.ServiceFacts, ok bool, err error)
  // portProbe is replaceable in tests.
  type portProber func(ctx context.Context, host string, port int) bool
  ```
  `Service` gains a field `assistProbe portProber` (nil → real TCP dial) and a small in-memory cache + per-user limiter (`sync.Mutex`, maps; no Redis).

Rules: `Assigned` = admin (non-external) or `pamEntryAllowed(..., "connect")`; `ApprovalRequired` = `require_approval || external`, false for a non-external admin; `ModeratorRequired` = `require_moderator`; `StepUpRequired` = `stepup.Gate(...).Required` with the request's caller (mode off → false); `DeviceTrustRequired` = `config.PAMDeviceGate` is `enforce`. `Service`: `Exists`, `HasTerminator`, `DialAllowed` all true for `direct` reach (no overlay involved); `CredentialMissing` = entry type in {rdp, ssh, vnc, telnet} and username empty and `vault_secret_id IS NULL` and `credential_entry_id IS NULL`; `PortOpen` = probe result for `direct` reach with a hostname and port, else nil. `website` entries: `CredentialMissing=false`, `PortOpen=nil`.

- [ ] **Step 1: Write the failing tests:**

```go
TestTargetEvidenceGrantedEntry        // entGranted (no creds in fixture) → Assigned, !ApprovalRequired, CredentialMissing
TestTargetEvidenceAdminBypass         // roles ["admin"], entHidden → Assigned, !ApprovalRequired
TestTargetEvidenceApproval            // entry with require_approval=true, granted → ApprovalRequired
TestTargetEvidenceModerator           // require_moderator=true → ModeratorRequired
TestTargetEvidenceCredentialPresent   // username set → !CredentialMissing
TestTargetEvidencePortProbe           // fake prober returns false → PortOpen=&false; true → &true; called once in 5 min for the same host:port (cache)
TestTargetEvidenceProbeLimitPerUser   // 21st distinct host for user A → PortOpen nil; user B's first probe still runs
TestTargetEvidenceZitiNoProbe         // reach_mode ziti → PortOpen nil, prober not called
TestTargetEvidenceNotPam              // "app:x" → ok=false
```

- [ ] **Step 2: Run** `go test ./internal/access -run TestTargetEvidence -count=1 -timeout 15m` (with `TEST_POSTGRES_DSN`) — expected: build failure.
- [ ] **Step 3: Implement** `target_evidence.go`.
- [ ] **Step 4: Run** the same command — expected: PASS.
- [ ] **Step 5: Commit** `feat(access): what the ladder needs to know about one privileged entry`.

### Task 4: `POST /my/diagnose/target`

**Files:**
- Modify: `internal/access/my_diagnose.go` (or new `my_diagnose_target.go`), `internal/access/service.go`, `api/openapi/access-service.yaml`, `changelog.d/connect-assistant-ladder.md`
- Test: `internal/access/my_diagnose_target_testdb_test.go`

**Interfaces:**
- Consumes: `assistMap`, `myDiagnosis` (device half), `targetEvidence`, `diagnose.Evaluate`.
- Produces: `func (s *Service) handleMyDiagnoseTarget(c *gin.Context)`.

Request: `{"target":"pam:<uuid>"}` or `{"group":["Servers","Türk Telekom"]}` (exactly one), optional `agent_id`. Response for a target:

```json
{"target":{"id":"pam:…","name":"PRTG Server 1"},
 "verdict":{…Evaluate output incl. ladder…},
 "first_failing_stage":"service",
 "bundle_requested":false}
```

For a group: device rungs once, then per target; `{"group":{"path":[…],"count":N,"ready":R,"truncated":false}, "device":{"ladder":[network,agent,tunnel,device_trust rungs]}, "targets":[{"id","name","first_failing_stage","causes":[…]}]}` — when any device rung fails, `targets` is `[]` and only the device ladder is returned (the design: "cihaz tarafında bir engel varsa uygulama listesi hiç açılmaz"). Device evidence comes from `myDiagnosis` for the newest or named device (it already queues a fresh bundle when needed; pass its `bundle_requested` through). A target or group not on the caller's map → `404 {"error":"no such destination"}`, byte-identical to a nonexistent one. A body with both `target` and `group`, or neither → `400`. A non-`pam:` node that is on the map → `200` with its person/entitlement/service rungs `unknown` (only PAM nodes gain target evidence in this slice). Devices: `agent_id` not the caller's → `404` as in `/my/diagnose`.

- [ ] **Step 1: Write the failing tests:**

```go
TestDiagnoseTargetLadder            // entGranted, fake prober open → first_failing_stage "agent" (fixture user has no device: NO_DEVICE) and service rung skipped
TestDiagnoseTargetHiddenIs404        // entHidden → 404 body == body for a random uuid
TestDiagnoseTargetGroupDeviceFirst   // group Türk Telekom, user without device → targets == [], device ladder agent fail
TestDiagnoseTargetGroupPerTarget     // same with a seeded live active compliant device + fresh clean bundle → one target with first_failing_stage "service" (CREDENTIAL_MISSING)
TestDiagnoseTargetBadBody            // both target and group, neither → 400
TestDiagnoseTargetAppNodeUnknown     // a link: node → 200, entitlement/service rungs unknown
```

- [ ] **Step 2: Run** `go test ./internal/access -run TestDiagnoseTarget -count=1 -timeout 15m` — expected: build failure.
- [ ] **Step 3: Implement** the handler; register `api.POST("/my/diagnose/target", svc.handleMyDiagnoseTarget)` next to `/my/diagnose`; OpenAPI path; changelog fragment (`### Added`).
- [ ] **Step 4: Run** the same tests, then `go run ./tools/routereach -fail ./internal ./cmd ./pkg`, `go run ./tools/orgscope -fail ./internal ./cmd`, `go run ./tools/zeroanswer -fail ./internal ./cmd`, `go test ./test/openapi`, `bash scripts/check-changelog-fragments.sh` — expected: all clean.
- [ ] **Step 5: Commit** `feat(access): walk the ladder for a place or a folder (POST /my/diagnose/target)`.

### Task 5: Whole-slice check

- [ ] `gofmt -l`, `go vet` on `internal/diagnose internal/access` clean; `go test ./internal/diagnose ./internal/connectassist`; `go test ./internal/access -run 'TargetEvidence|DiagnoseTarget|MyDiagnose|AssistMap|MyDestinations|MyEntitlements' -count=1 -timeout 30m`; `tools/sqlprepare -fail` against a freshly migrated scratch DB; `go build ./cmd/access-service`.
