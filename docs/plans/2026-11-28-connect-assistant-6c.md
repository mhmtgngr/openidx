# Connect Assistant 6c — action cards and intents: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The server can hand a person a card ("PRTG Server 1 · RDP · Türk Telekom [Connect]") for a place on their own map, record that it did, and tie the click that follows to that card — while the click itself still goes through the existing endpoint and every one of its gates.

**Architecture:** Migration 267 adds `agentic_intents` (one offered card, five-minute life, single use) and `applications.aliases`. `internal/access/assist_intents.go` mints a card for a node of the caller's map (`offerCard`), checks an `X-Assist-Intent` header on the two endpoints a card drives (PAM connect, PAM launch-approval request) and marks the intent used after the action succeeded. `POST /my/assist/cards` mints from outside the model (the console's search box in 6e); 6d's tools call `offerCard` directly. `ASSIST_CONNECT=off|observe|on` (default `observe`) gates minting.

**Tech Stack:** Go, Postgres migration (no `DO $$`), existing `assistMap`, `connectPamEntry` hooks, `createPamAccessRequest`, `logAuditEvent`.

**Spec:** `docs/plans/2026-11-28-baglan-asistani-design.md` — "Eylem kartı ve niyet kaydı", the security table rows "Sahte kart", "Denetim", "Acil durdurma", slice 6c. Builds on 6a/6b (PR #1299).

## Global Constraints

- A card is minted only for a node on the caller's own map (`assistMap`); its name, kind and folder come from that node, never from the request.
- An intent belongs to one organization and one person, lives **5 minutes**, and is used **once**. Statuses: `offered`, `used`, `expired`. Kinds (CHECK): `connect`, `request_access`, `fix`, `step_up`, `enroll_device` — only `connect` and `request_access` are minted in this slice.
- An intent never authorizes anything: the endpoint a card drives applies all of its own gates. A header that does not check out answers `409 {"error":"this card is no longer valid; open it again","code":"assist_intent_invalid"}` before any gate runs (no approval or credential is spent on it). A request without the header behaves exactly as today.
- The intent is marked `used` only after the action succeeded; a launch refused by a gate leaves the card usable until it expires.
- `ASSIST_CONNECT`: `off` → minting answers `404 {"error":"not available"}`; `observe` → the intent is stored and audited and the response carries `"cards": []` and `"observe": true`; `on` → the card is returned. Unknown values refuse to start (same rule as the tri-state gates). Default `observe`.
- Audit events: `assist.intent.offered`, `assist.intent.used`, `assist.intent.expired` (written when an expired intent is presented). Details carry intent id, kind, target id — never names or addresses.
- `pam_entry_sessions.assist_intent_id` (nullable) records the card a session came from.
- Row level security forced on `agentic_intents`, scoped on `app.org_id`; grants to `openidx_app`.
- Test addresses RFC 5737; commits signed off; trailer `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` + the session line.

## Review Focus

1. Someone else's intent id (same org, other person) in the header → 409, and the launch does not happen.
2. A card for a `request_access` place presented on the connect endpoint (kind mismatch) → 409.
3. Two launches racing with the same intent → at most one marks it used; the second launch is not blocked by the race (it already passed its gates) but the intent is not "used twice".
4. An intent minted while the node was `ready`, presented after the person lost the grant → the endpoint's own gate refuses (403), intent stays `offered`.
5. `ASSIST_CONNECT=observe` never returns a card body a client could render.

---

### Task 1: Migration 267

**Files:**
- Create: `internal/migrations/sql_v267.go`, `internal/migrations/v267_assist_intents_test.go`
- Modify: `internal/migrations/loader.go` (append version 267, name `assist_intents`)

Up SQL (exact table shape):

```sql
CREATE TABLE IF NOT EXISTS agentic_intents (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id      UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id  UUID,
    kind        VARCHAR(16) NOT NULL CHECK (kind IN ('connect','request_access','fix','step_up','enroll_device')),
    target_id   VARCHAR(80) NOT NULL,
    status      VARCHAR(12) NOT NULL DEFAULT 'offered' CHECK (status IN ('offered','used','expired')),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_agentic_intents_user ON agentic_intents (org_id, user_id, created_at DESC);
-- grant, policy pol_agentic_intents_org_scope (USING + WITH CHECK on app.org_id), ENABLE + FORCE RLS as in sql_v266.go
ALTER TABLE applications ADD COLUMN IF NOT EXISTS aliases TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE pam_entry_sessions ADD COLUMN IF NOT EXISTS assist_intent_id UUID;
```

Down: drop the two columns and the table.

- [ ] **Step 1:** Write `TestMigrationV267AssistIntentsShape` (same form as `v266_login_addresses_test.go`): registered; up contains the CREATE TABLE line, both CHECKs, `REFERENCES users(id) ON DELETE CASCADE`, the index, `ENABLE ROW LEVEL SECURITY`, `FORCE  ROW LEVEL SECURITY`, the GRANT, `applications ADD COLUMN IF NOT EXISTS aliases`, `pam_entry_sessions ADD COLUMN IF NOT EXISTS assist_intent_id`; down drops all three; no `DO $$`.
- [ ] **Step 2: Run** `go test ./internal/migrations -run V267` — expected: FAIL (not registered).
- [ ] **Step 3:** Write the migration and register it.
- [ ] **Step 4: Run** `go test ./internal/migrations -run 'V267|Registry|Loader|Order'` — expected: PASS; then migrate a scratch DB to latest (`go run ./cmd/migrate up` on a fresh database in `oidx-testpg`) — expected: 267 applied.
- [ ] **Step 5: Commit** `feat(migrations): 267, a card the assistant offered`.

### Task 2: `ASSIST_CONNECT`

**Files:**
- Modify: `internal/common/config/config.go` (field `AssistConnect string \`mapstructure:"assist_connect"\``, default `"observe"`, env mapping `ASSIST_CONNECT`, validation in `Load` refusing anything but off|observe|on, case/space-insensitive, empty = observe), accessor `func (c *Config) AssistConnectMode() string` returning `off`, `observe` or `on`.
- Test: `internal/common/config/assist_connect_test.go`

- [ ] **Step 1:** Tests `TestAssistConnectDefaultsToObserve`, `TestAssistConnectAcceptsCaseAndSpace` (`" On "` → `on`), `TestAssistConnectRefusesUnknown` (`enforce` → Load error naming `ASSIST_CONNECT`). Follow an existing config test that drives `Load` through the environment.
- [ ] **Step 2: Run** `go test ./internal/common/config -run AssistConnect` — expected: build failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4: Run** `go test ./internal/common/config` and `go run ./tools/deadconfig -fail` — expected: PASS (the accessor gains its reader in Task 3; if deadconfig fails before then, run it after Task 3 and say so in the ledger).
- [ ] **Step 5:** Commit together with Task 3.

### Task 3: Minting and checking intents

**Files:**
- Create: `internal/access/assist_intents.go`
- Modify: `internal/connectassist/model.go` (Node gains `URL string \`json:"-"\``), `internal/access/my_destinations.go` (fill `URL` for route/app/link nodes: `from_url`, `base_url`, link `url`; PAM website nodes get their `url`)
- Test: `internal/access/assist_intents_testdb_test.go`

**Interfaces:**
- Produces:
  ```go
  type assistCard struct {
      IntentID  string             `json:"intent_id"`
      Kind      string             `json:"kind"`        // connect | request_access
      TargetID  string             `json:"target_id"`
      Name      string             `json:"name"`
      What      connectassist.Kind `json:"what"`
      Group     []string           `json:"group"`
      Action    cardAction         `json:"action"`
      ExpiresAt time.Time          `json:"expires_at"`
  }
  type cardAction struct {
      Method string `json:"method"`          // POST for pam, GET for open_url
      Path   string `json:"path,omitempty"`  // /api/v1/access/pam/entries/<id>/connect | /request
      URL    string `json:"url,omitempty"`   // open_url targets only
  }
  var errNoCard = errors.New("no card for this place")
  func (s *Service) offerCard(c *gin.Context, orgID, userID, sessionID, kind, nodeID string) (*assistCard, error)
  func (s *Service) checkIntent(c *gin.Context, orgID, userID, kind, targetID string) (intentID string, ok bool) // ok=false → 409 written
  func (s *Service) markIntentUsed(c *gin.Context, orgID, intentID string) bool
  ```

Rules for `offerCard`: the node must be on `assistMap` (else `errNoCard`); `connect` needs `Status == ready`; `request_access` needs a `pam:` node whose `targetEvidence` says `Assigned && ApprovalRequired`; anything else `errNoCard`. Action: `pam:` → `POST /api/v1/access/pam/entries/<uuid>/connect` (or `/request`); `route:`/`app:`/`link:` → `GET` with `URL` (a `connect` card only). Inserts the intent (`expires_at = now + 5m`), audits `assist.intent.offered`.

Rules for `checkIntent`: no header → `("", true)`. Header present: must parse as a UUID, and a row must exist with this org, this user, this kind, this target, status `offered`; if it exists but has expired, set `status='expired'`, audit `assist.intent.expired`, then refuse. Any refusal writes the 409 above.

`markIntentUsed`: `UPDATE … SET status='used', used_at=NOW() WHERE id=$1 AND org_id=$2 AND status='offered' AND expires_at > NOW()`; true only when one row changed; audits `assist.intent.used` when true.

- [ ] **Step 1: Write the failing tests:**

```go
TestOfferCardConnectReady        // pam:entGranted → card kind connect, Name "PRTG Server 1", Action POST /api/v1/access/pam/entries/<id>/connect, ExpiresAt ≈ now+5m, row offered
TestOfferCardHiddenIsNoCard      // pam:entHidden → errNoCard, no row written
TestOfferCardNotReadyNoConnect   // pam:entApproval kind connect → errNoCard
TestOfferCardRequestAccess       // pam:entApproval kind request_access → card, Action .../request
TestOfferCardRequestNeedsGrant   // pam:entViewOnly kind request_access → errNoCard
TestOfferCardLink                // link node kind connect → Action GET with URL "https://wiki.example.org"
TestCheckIntentNoHeader          // → ("", true)
TestCheckIntentOwnFresh          // own offered → (id, true)
TestCheckIntentOtherPersons      // other user's id → 409, false
TestCheckIntentKindMismatch      // request_access intent on connect → 409
TestCheckIntentTargetMismatch    // intent for entGranted presented for entByGroup → 409
TestCheckIntentExpired           // expires_at in the past → 409, row now 'expired'
TestCheckIntentNotAUUID          // "abc" → 409
TestMarkIntentUsedOnce           // first true, second false
```

- [ ] **Step 2: Run** `go test ./internal/access -run 'TestOfferCard|TestCheckIntent|TestMarkIntent' -count=1 -timeout 15m` (with `TEST_POSTGRES_DSN`) — expected: build failure.
- [ ] **Step 3:** Implement.
- [ ] **Step 4: Run** the same — expected: PASS. Run `go run ./tools/deadconfig -fail` and `go run ./tools/inertswitch -fail` — expected: clean.
- [ ] **Step 5: Commit** (Tasks 2+3) `feat(access): offer a card for a place, and know the click that follows`.

### Task 4: The two endpoints honour the header

**Files:**
- Modify: `internal/access/pam_launch.go` (`handlePamConnect`, `createPamAccessRequest`), `internal/access/pam_launch.go` `recordPamLaunch` caller via the `AfterLaunch` hook (write `assist_intent_id` on the session row)
- Test: `internal/access/assist_intents_launch_testdb_test.go`

`handlePamConnect`: `checkIntent(c, org, user, "connect", "pam:"+id)` first; on ok with an id, pass an `AfterLaunch` hook that runs `markIntentUsed` and, when it returns true, `UPDATE pam_entry_sessions SET assist_intent_id=$1 WHERE id=$2 AND org_id=$3`. The website branch of `connectPamEntry` returns before `AfterLaunch`: mark the intent used there too (a `pamConnectHooks.AfterURL func(c *gin.Context)` hook, called right before the url response). `createPamAccessRequest`: `checkIntent(…, "request_access", "pam:"+entryID)` before the ACL check; `markIntentUsed` after the insert succeeded; the route-based Guacamole request path (which also calls `createPamAccessRequest`) passes no header and is unaffected.

- [ ] **Step 1: Write the failing tests** (drive the handlers through a gin router with the `X-Assist-Intent` header; use a test Guacamole broker stub only if the launch needs one — otherwise assert on the website branch and on the request endpoint, plus a refused launch):

```go
TestConnectWithForeignIntentIs409          // other person's intent → 409 assist_intent_invalid, no pam_entry_sessions row
TestConnectWebsiteMarksIntentUsed          // website entry + own intent → 200 url, intent used
TestConnectRefusedByGateKeepsIntent        // own intent, grant removed after offering → 403, intent still offered
TestRequestWithIntentMarksUsed             // entApproval + request_access intent → 201, intent used
TestRequestWithConnectIntentIs409          // connect intent on /request → 409
TestConnectWithoutHeaderUnchanged          // no header → same status as before this change (website entry: 200)
```

- [ ] **Step 2: Run** `go test ./internal/access -run 'TestConnectWith|TestConnectWebsite|TestConnectRefused|TestRequestWith' -count=1 -timeout 15m` — expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4: Run** the same, then `go test ./internal/access -run 'PamLaunch|PamConnect|PamRequest|ExternalLaunch|Moderation' -count=1 -timeout 30m` — expected: PASS (unchanged behaviour without the header).
- [ ] **Step 5: Commit** `feat(access): a card's click is tied to the card, and spends it only on success`.

### Task 5: `POST /my/assist/cards`

**Files:**
- Modify: `internal/access/assist_intents.go`, `internal/access/service.go` (next to `/my/destinations`), `api/openapi/access-service.yaml`, `changelog.d/connect-assistant-cards.md`
- Test: `internal/access/assist_intents_testdb_test.go`

Body `{"target":"pam:<uuid>","kind":"connect"}`; `kind` defaults to `connect`; unknown kind → 400. `errNoCard` → `404 {"error":"no card for this place"}` (same answer for a hidden or missing place). Response `{"cards":[card]}` under `on`; `{"cards":[],"observe":true}` under `observe` (intent still stored and audited); `404 {"error":"not available"}` under `off` (nothing stored). Rate limit: at most **30 cards per person per 10 minutes** (in-process, same shape as the probe budget) → 429.

- [ ] **Step 1: Write the failing tests:** `TestAssistCardsOn`, `TestAssistCardsObserveReturnsNoCard` (row exists, body has no `intent_id`), `TestAssistCardsOffStoresNothing`, `TestAssistCardsHiddenSameAsMissing` (byte-identical 404), `TestAssistCardsBadKind`, `TestAssistCardsRateLimited` (31st → 429).
- [ ] **Step 2: Run** them — expected: FAIL.
- [ ] **Step 3:** Implement, register `api.POST("/my/assist/cards", svc.handleAssistCards)`, OpenAPI path, changelog fragment.
- [ ] **Step 4: Run** them, then `routereach`, `orgscope`, `zeroanswer`, `tablewriters`, `deadconfig`, `inertswitch`, `go test ./test/openapi`, changelog check — expected: clean.
- [ ] **Step 5: Commit** `feat(access): ask for a card for a place (POST /my/assist/cards)`.

### Task 6: Whole-slice check

- [ ] `gofmt`/`go vet` clean; `go test ./internal/migrations ./internal/common/config ./internal/connectassist ./internal/diagnose`; the `internal/access` patterns of Tasks 3–5 plus `TargetEvidence|DiagnoseTarget|AssistMap|MyDestinations|MyEntitlements|PamList|MyResources`; `tools/sqlprepare -fail` on a freshly migrated scratch DB; `go build ./cmd/access-service ./cmd/migrate`.
