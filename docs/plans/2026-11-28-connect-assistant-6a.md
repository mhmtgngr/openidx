# Connect Assistant 6a — application map and resolver: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A signed-in person can ask "where can I go that matches this text?" and "what am I entitled to?" and get an answer built only from what they may already see, with no model involved.

**Architecture:** A pure package `internal/connectassist` holds the read model (`Map` of `Node`s) and the matcher (`Resolve`); it imports nothing from `internal/access` and touches no database. `internal/access` gathers the nodes for the caller from the three sources that already decide visibility (My Network resources, PAM entries the caller holds a grant on, quick links at or below the caller's role) and serves two read-only routes.

**Tech Stack:** Go (gin, pgx), existing test helpers in `internal/access`; no new dependency, no migration.

**Spec:** `docs/plans/2026-11-28-baglan-asistani-design.md` (sections "Uygulama haritası", "Yetkilerin denetimi", slice 6a).

## Global Constraints

- The map contains **only nodes the caller can already see**; a node the caller cannot see is indistinguishable from one that does not exist.
- No description, note or free-text field leaves the server in these responses: name, kind, group path, aliases (tags), reach, status only.
- Host and IP are matched server-side and are **not** returned in the response (`mask` rule of the design).
- At most **8** matches per query. Query text at most **200** runes.
- No model call, no new table, no migration (`applications.aliases` arrives with migration 267 in slice 6c).
- Turkish letter case: `İ`/`i`/`I`/`ı` fold together for matching ("IK" matches "İK Portalı").
- Routes are added to `api/openapi/access-service.yaml`; commits are signed off (`git commit -s`); run agent/plugin-style tests with `umask 022`.
- Test addresses use RFC 5737 ranges (`192.0.2.x`, `198.51.100.x`), never `10.x` (topology guard).

## Review Focus

1. A query that is only punctuation or whitespace returns no matches, not every node.
2. Two nodes with the same name in different folders are both returned, told apart by group path.
3. A query that names a folder ("türk telekom") returns a group result, not eight arbitrary members.
4. A PAM entry whose only grant has expired is absent from the map.
5. The same PAM entry reachable as a brokered My Network resource and as a PAM entry appears once.

---

### Task 1: Folding and the node model

**Files:**
- Create: `internal/connectassist/model.go`
- Create: `internal/connectassist/fold.go`
- Test: `internal/connectassist/fold_test.go`

**Interfaces:**
- Produces:
  ```go
  type Kind string // "web", "remote_desktop", "ssh", "database", "link"
  type Node struct {
      ID      string   // stable, source-prefixed: "pam:<uuid>", "app:<uuid>", "route:<id>", "link:<uuid>"
      Name    string
      Kind    Kind
      Group   []string // folder path, outermost first; empty when none
      Aliases []string // tags
      Reach   string   // "browser" | "broker" | "agent" | "url"
      Status  string   // "ready" | "request_access" | "needs_setup"
      Host    string   // matched, never serialised (json:"-")
  }
  type Map struct{ Nodes []Node }
  func Fold(s string) string
  ```

- [ ] **Step 1: Write the failing test** `TestFold` in `fold_test.go`, table-driven:

```go
cases := map[string]string{
    "İK Portalı":        "ik portali",
    "IK":                "ik",
    "ık":                "ik",
    "  PRTG   Server 1 ": "prtg server 1",
    "Türk-Telekom/ŞUBE": "turk telekom sube",
    "!!!":               "",
}
```

- [ ] **Step 2: Run** `go test ./internal/connectassist -run TestFold` — expected: build failure, `Fold` undefined.
- [ ] **Step 3: Implement** `Fold(s string) string` in `fold.go`: map `İ`,`I`,`ı`→`i`, `Ş`/`ş`→`s`, `Ğ`/`ğ`→`g`, `Ü`/`ü`→`u`, `Ö`/`ö`→`o`, `Ç`/`ç`→`c`; lower-case the rest; every rune that is not a letter or digit becomes a space; collapse runs of spaces; trim. Declare the types in `model.go` with `Host` tagged `json:"-"`.
- [ ] **Step 4: Run** the same command — expected: PASS.
- [ ] **Step 5: Commit** `feat(connectassist): node model and Turkish-aware folding`.

### Task 2: Resolve

**Files:**
- Create: `internal/connectassist/resolve.go`
- Test: `internal/connectassist/resolve_test.go`

**Interfaces:**
- Consumes: `Node`, `Map`, `Fold` from Task 1.
- Produces:
  ```go
  const MaxMatches = 8
  const MaxQueryRunes = 200
  type Match struct { Node Node; Score int }
  type Group struct { Path []string; Members []Node } // every node under the path
  type Result struct { Matches []Match; Group *Group }
  func Resolve(query string, m Map) Result
  ```

Scoring (highest wins, ties broken by `Status=="ready"` first, then name):

| Evidence | Score |
|---|---|
| folded name equals folded query | 100 |
| an alias equals the query | 90 |
| host equals the query (compared lower-case, unfolded) | 85 |
| name starts with the query | 70 |
| every query word is a prefix of some name word | 60 |
| every query word is found in name, alias or group words | 40 |
| otherwise | no match |

Group rule: when the folded query equals the folded last element of a node's `Group` path, or the whole folded path joined by spaces, `Result.Group` is set to that path with all nodes under it, and `Matches` still lists individual name matches (possibly none).

- [ ] **Step 1: Write the failing tests** in `resolve_test.go` over one fixture map (`PRTG Server 1` in `Servers/Türk Telekom` host `192.0.2.17` tags `izleme`; `PRTG Server 2` same folder; `File Server 1` same folder; `File Server 1` in `Servers/Test`; `İK Portalı` web, no group; ten more `Node NN` to exceed the cap):

```go
TestResolveExactNameWins        // "prtg server 1" → Matches[0].Node.Name == "PRTG Server 1", Score 100
TestResolvePrefixFindsBoth      // "prtg" → two matches, both PRTG, in name order
TestResolveAlias                // "izleme" → PRTG Server 1, Score 90
TestResolveHost                 // "192.0.2.17" → PRTG Server 1, Score 85
TestResolveTurkishCase          // "IK" → İK Portalı
TestResolveSameNameTwoFolders   // "file server 1" → 2 matches with different Group
TestResolveGroup                // "türk telekom" → Group.Path == ["Servers","Türk Telekom"], len(Group.Members) == 3
TestResolveCapsAtEight          // "node" → len(Matches) == 8
TestResolveEmptyAndPunctuation  // "", "   ", "!!!" → zero Matches, nil Group
TestResolveOverlongQuery        // 201 runes → zero Matches, nil Group
TestResolveReadyFirstOnTie      // two score-70 nodes, the "ready" one first
```

- [ ] **Step 2: Run** `go test ./internal/connectassist` — expected: build failure, `Resolve` undefined.
- [ ] **Step 3: Implement** `Resolve` per the table above. Word split is on the spaces `Fold` leaves.
- [ ] **Step 4: Run** `go test ./internal/connectassist` — expected: PASS.
- [ ] **Step 5: Commit** `feat(connectassist): resolve a person's words against their map`.

### Task 3: Build the caller's map

**Files:**
- Create: `internal/access/my_destinations.go`
- Modify: `internal/access/pam_entries.go` (extract the grant predicate of `handlePamListEntries`, lines ~744-756, into a function both callers use)
- Test: `internal/access/my_destinations_testdb_test.go`

**Interfaces:**
- Consumes: `connectassist.Node`, `connectassist.Map`; existing `s.browserResources`, `s.brokeredResources`, `s.agentResources` (`my_resources.go`), `s.resolvePamCaller`, `pamCallerRoles`, `s.userGroupIDs`, `s.callerMaxRank`, `quickLinkRank`.
- Produces:
  ```go
  // pamGrantVisibleSQL returns the " AND EXISTS (...)" clause that limits
  // pam_entries e to those the user ($userIdx) holds an unexpired grant on.
  func pamGrantVisibleSQL(userIdx, rolesIdx, groupsIdx int) string
  // assistMap gathers every destination the caller may see.
  func (s *Service) assistMap(c *gin.Context, orgID, userID string) (connectassist.Map, error)
  ```

Node ids: `pam:<entry id>`, `app:<application id>` for agent resources, `route:<id>` for browser resources, `link:<quick link id>`. A brokered My Network resource whose target is a PAM entry already in the map is dropped (PAM node wins). A quick link of type PAM that points at an entry already in the map is dropped. PAM folder path is built from `pam_folders` (walk `parent_id`, outermost first). Admin callers see every PAM entry of the org, exactly as `handlePamListEntries` does. PAM rows are read with `LIMIT 2000`.

- [ ] **Step 1: Write the failing tests** (DB-backed, following `my_resources_test.go` setup):

```go
TestAssistMapPamOnlyGranted      // user with a grant on entry A, none on B → map has pam:A, not pam:B
TestAssistMapExpiredGrantAbsent  // grant with expires_at in the past → entry absent
TestAssistMapGroupGrant          // grant to a group the user is in → entry present
TestAssistMapFolderPath          // entry in folder Türk Telekom under Servers → Group == ["Servers","Türk Telekom"]
TestAssistMapNoDuplicate         // entry also returned by brokeredResources → one node
TestAssistMapQuickLinkRank       // link with min_role admin, caller is user → absent
TestAssistMapOtherOrgAbsent      // entry of another organization → absent
```

- [ ] **Step 2: Run** `go test ./internal/access -run TestAssistMap -timeout 20m` — expected: build failure, `assistMap` undefined.
- [ ] **Step 3: Extract** `pamGrantVisibleSQL` and make `handlePamListEntries` use it; run `go test ./internal/access -run 'PamList|PamEntr' -timeout 20m` — expected: PASS, unchanged behaviour.
- [ ] **Step 4: Implement** `assistMap`.
- [ ] **Step 5: Run** `go test ./internal/access -run TestAssistMap -timeout 20m` — expected: PASS.
- [ ] **Step 6: Commit** `feat(access): build the map of what a person may reach`.

### Task 4: `GET /my/destinations`

**Files:**
- Modify: `internal/access/my_destinations.go`, `internal/access/service.go` (next to `/my/resources`, line ~699), `api/openapi/access-service.yaml`
- Test: `internal/access/my_destinations_testdb_test.go`

**Interfaces:**
- Consumes: `assistMap`, `connectassist.Resolve`.
- Produces: `func (s *Service) handleMyDestinations(c *gin.Context)`; response

```json
{"matches":[{"id":"pam:…","name":"PRTG Server 1","kind":"remote_desktop","group":["Servers","Türk Telekom"],"reach":"broker","status":"ready","score":100}],
 "group":{"path":["Servers","Türk Telekom"],"count":3,"ready":2},
 "total_visible":153}
```

`q` missing or longer than 200 runes → `400 {"error":"send a search of up to 200 characters"}`. No `q` match → `200` with `"matches":[]` and no `group`. The response never contains `host`, `description` or `aliases`.

- [ ] **Step 1: Write the failing tests:**

```go
TestMyDestinationsFindsGranted     // q=prtg → 200, one match, id has prefix "pam:"
TestMyDestinationsHidesUngranted   // q=<name of an ungranted entry> → 200, matches == []
TestMyDestinationsSameAsMissing    // body for an ungranted entry's name == body for a name that exists nowhere (byte-identical)
TestMyDestinationsNoHostInBody     // raw body does not contain the entry's hostname
TestMyDestinationsGroup            // q=türk telekom → group.count == 3
TestMyDestinationsBadQuery         // no q, and 201-rune q → 400
TestMyDestinationsUnauthenticated  // no token → 401
```

- [ ] **Step 2: Run** `go test ./internal/access -run TestMyDestinations -timeout 20m` — expected: FAIL (404).
- [ ] **Step 3: Implement** the handler and register `api.GET("/my/destinations", svc.handleMyDestinations)`; add the path to `api/openapi/access-service.yaml` modelled on `/my/resources`.
- [ ] **Step 4: Run** the same command, then `go test ./internal/common/middleware -run Census` and the OpenAPI route check (`go test ./... -run OpenAPI` in `internal/access` if present) — expected: PASS.
- [ ] **Step 5: Commit** `feat(access): search what I may reach (GET /my/destinations)`.

### Task 5: `GET /my/entitlements`

**Files:**
- Create: `internal/access/my_entitlements.go`
- Modify: `internal/access/service.go`, `api/openapi/access-service.yaml`
- Test: `internal/access/my_entitlements_testdb_test.go`

**Interfaces:**
- Consumes: `appaccess.AppsForUser`, `s.userGroupIDs`, `pamCallerRoles`, tables `pam_entry_grants`, `pam_entry_access_requests`, `pam_entries`.
- Produces: `func (s *Service) handleMyEntitlements(c *gin.Context)`; response

```json
{"applications":[{"id":"app:…","name":"Activity Management"}],
 "privileged":[{"id":"pam:…","name":"PRTG Server 1","actions":["connect"],"via":"group","expires_at":"2026-12-28T00:00:00Z","expires_soon":false}],
 "requests":[{"id":"…","target":"pam:…","name":"File Server 1","status":"pending","requested_at":"…"}]}
```

`via` is `user`, `role` or `group` (the most direct one when several grant it: user, then group, then role). `expires_soon` is true when `expires_at` is within **7 days**. Expired grants are omitted. Only the caller's own requests are listed, newest first, at most 50.

- [ ] **Step 1: Write the failing tests:**

```go
TestMyEntitlementsListsGrant        // direct grant → privileged has it, via "user", actions ["connect"]
TestMyEntitlementsViaGroup          // group grant only → via "group"
TestMyEntitlementsExpiresSoon       // expires in 3 days → expires_soon true; in 30 days → false
TestMyEntitlementsOmitsExpired      // expired grant → absent
TestMyEntitlementsOwnRequestsOnly   // another user's pending request → absent
TestMyEntitlementsOtherOrgAbsent    // grant in another organization → absent
```

- [ ] **Step 2: Run** `go test ./internal/access -run TestMyEntitlements -timeout 20m` — expected: FAIL (404).
- [ ] **Step 3: Implement** the handler, register `api.GET("/my/entitlements", svc.handleMyEntitlements)`, add the OpenAPI path.
- [ ] **Step 4: Run** the same command — expected: PASS.
- [ ] **Step 5: Add** `changelog.d/connect-assistant-map.md` (`### Added`, two routes, one paragraph in the style of the existing fragments) and commit `feat(access): what am I entitled to (GET /my/entitlements)`.

### Task 6: Whole-slice check

- [ ] **Step 1:** `gofmt -l internal/connectassist internal/access` prints nothing; `go vet ./internal/connectassist ./internal/access` is clean.
- [ ] **Step 2:** `go test ./internal/connectassist ./internal/common/middleware` — PASS. `go test ./internal/access -run 'AssistMap|MyDestinations|MyEntitlements|PamList|MyResources' -timeout 30m` — PASS.
- [ ] **Step 3:** If a migrated DB is available, run `tools/sqlprepare` for the new queries; otherwise note it as not run.
- [ ] **Step 4:** On the box (read-only, no deploy): build `cmd/access-service` to confirm it links.
