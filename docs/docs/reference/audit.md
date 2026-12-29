# audit

`import "github.com/openidx/openidx/internal/audit"`

Package audit provides tamper-evident event logging, compliance reporting, real-time WebSocket streaming, and webhook delivery. Runs as the Audit Service on port **8004**.

## Service

```go
type Service struct { /* unexported fields */ }

func NewService(db *database.PostgresDB, es *database.ElasticsearchClient, cfg *config.Config, logger *zap.Logger) *Service
```

## Routes

```go
func RegisterRoutes(router *gin.Engine, svc *Service, extraMiddleware ...gin.HandlerFunc)
```

`POST /api/v1/audit/events` is the ingestion endpoint: the server-to-server
write path, which access-service uses to post PAM and proxy events with no user
token. It takes the internal service token instead: `X-Internal-Token` must
equal `INTERNAL_SERVICE_TOKEN`, compared in constant time, or the answer is 401
and nothing is written. A user's access token does not count, whatever its
roles; nothing in the product writes events on a user's behalf. With
`INTERNAL_SERVICE_TOKEN` unset the endpoint accepts no events, and the service
warns at startup. The shipped edges refuse the route outright.

Everything else reads or exports the trail and carries the JWT middleware
passed as `extraMiddleware`: `GET /events`, `GET /events/:id`,
`GET /events/search`, `GET /event-types`, `GET /chain/verify`,
`GET /statistics`, `GET /usage`, the `/reports` group and `POST /export`.

`AUDIT_EDGE_ADDR` (for example `:8014`) starts a second listener that serves
every route except ingestion, which answers 404 there. It is for an edge that
cannot refuse `POST /api/v1/audit/events` while passing the `GET` of the same
path: a Kubernetes Ingress cannot match on method, so the Helm chart routes the
audit prefix to this listener.

## Audit Events

```go
type ServiceAuditEvent struct {
    ID string; Timestamp time.Time
    EventType EventType; Category EventCategory; Action string; Outcome ServiceEventOutcome
    ActorID, ActorType, ActorIP, TargetID, TargetType, ResourceID string
    Details map[string]interface{}; SessionID, RequestID string
}

type EventType string     // "authentication", "authorization", "user_management", "group_management", "role_management", "configuration", "data_access", "system"
type EventCategory string // "security", "compliance", "operational", "access"
type ServiceEventOutcome string // "success", "failure", "pending"
```

## Tamper evidence (hash chain)

```go
type ChainSealer struct { /* unexported fields */ }
func NewChainSealer(db poolQuerier, secret string, log *zap.Logger) (*ChainSealer, error)
func (s *ChainSealer) Start(ctx context.Context, interval time.Duration)
func (s *ChainSealer) SealAll(ctx context.Context) (int, error)
func (s *ChainSealer) VerifyChain(ctx context.Context, orgID string, known ...ChainHead) (*ChainVerification, error)

type ChainVerification struct {
    OrgID string; Sealed, Unsealed, LastSeq int64
    Intact bool; Break, BreakEventID string
    Head *ChainHead; Unified *ChainVerification
}
type ChainHead struct { Sequence int64; Hash string; SealedAt time.Time /* … */ }
```

Audit rows are written unchained and sealed by a background sweep, which chains
each organization's events into its own sequence: `chain_seq` dense from 1,
`prev_hash` linking to the event before it, and `event_hash` an HMAC-SHA256 over
a canonical form of **every** stored column (migration v181 adds the three
columns). The sweep runs under a per-org advisory lock, so one order is
produced no matter how many services are writing.

`unified_audit_events`, which holds device and agent, proxy, overlay and
kill-switch events, gets a second sequence per
organization from the same sweep and key (migration v282). `Unified` carries its
result. Its rows keep the ids of a user or route that has since been deleted.

Sealing is a sweep rather than a hash on insert because sixteen statements
across the tree insert into `audit_events`, several inside request transactions:
taking a per-org lock at each would put a serialization point in the middle of
login. The consequence is stated rather than hidden — an event is tamper-evident
once sealed, and `VerifyChain` reports the unsealed count so the sweep's lag is
visible in the evidence rather than assumed away.

### Chain heads

Rows vouch for the rows before them, so the newest ones need something else to
vouch for them. In the transaction that seals a batch, the sealer records the
chain's head in `audit_chain_heads`: organization, table, sequence, hash and
time, signed with the chain key (migration v282). Verification requires the
chain to reach the head and to hold the hash it names. A trigger lets a head
only move forward, and refuses to delete one while its organization exists. When
rows up to the head are missing, the sealer goes on after the head, so later
events do not fill the gap.

With the SIEM forwarder on, a head that has moved is also sent to the SIEM, at
most every five minutes per chain, as an event of type `audit.chain_head`. This
needs `DATABASE_BYPASS_URL`, which production requires; without it heads are
recorded and verified, but not sent.

| Field (syslog, HEC / CEF) | Content |
| --- | --- |
| `org_id` / `orgId` | the organization |
| `target_type` / `targetType` | the table |
| `target_id` / `duser` | `<table>:<sequence>:<hash>` |
| time / `rt` | when it was sealed, in milliseconds |
| `event_id` / `eventId` | the signature |

The signature is the hex HMAC-SHA256, under `AUDIT_CHAIN_SECRET`, of
`audit_chain_head`, the table, the organization, the sequence, the hash and the
time (UTC, `2006-01-02T15:04:05.000Z`), joined with NUL bytes.

To check the database against a head the SIEM holds, pass its `target_id` to
the verify endpoint as `head`. The parameter can be repeated, for example once
per table. An event that is gone, or another one in its place, is a break.

```bash
curl -sS -G -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "head=audit_events:18342:$HASH" \
  http://localhost:8004/api/v1/audit/chain/verify
```

### What is detected

| Change to the database | Database alone | With the heads in the SIEM |
| --- | --- | --- |
| A sealed row edited, or a row deleted from inside the chain | yes | yes |
| The newest sealed rows deleted, or unsealed and edited, while the head stands | yes | yes |
| Any sealed rows edited or deleted, however old, by someone who can also remove the trigger and replace or delete the head | **no** | yes, for events up to the last head the SIEM received |
| A row edited or deleted before it was sealed | no | not by the chain; compare with the event in the SIEM if it had been sent |
| Anything done by someone who holds `AUDIT_CHAIN_SECRET` and can write the database | no | yes, for events up to the last head the SIEM received |

So someone with full write access to the database, such as its owner or a
superuser, is **not covered when there is no copy outside it**: they can put
back an earlier, consistent state of the rows and the head. Forward to a SIEM
that the database's administrators cannot change, and check its heads with the
`head` parameter; the plain verify call sees only the database. The last column
does not hold for what was changed before a head reached the SIEM. If heads stop
arriving for an organization that is active, find out why. Restoring the
database from a backup also puts it behind the heads in the SIEM.

`AUDIT_CHAIN_SECRET` is generated separately from every other secret and belongs
in a different trust domain from the audit database.

### Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `AUDIT_CHAIN_SECRET` | *(empty)* | HMAC key. Empty means the chain does not run; `ValidateProduction` refuses a production start without it. `scripts/generate-secrets.sh` writes one. |
| `AUDIT_CHAIN_INTERVAL` | `60s` | How often the sweep looks for unsealed rows. |

### Verifying a trail

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  http://localhost:8004/api/v1/audit/chain/verify
```

```json
{
  "enabled": true,
  "org_id": "…",
  "sealed_events": 18342,
  "unsealed_events": 7,
  "last_sequence": 18342,
  "intact": true,
  "head": {"sequence": 18342, "hash": "…", "sealed_at": "…"},
  "unified_events": {
    "org_id": "…",
    "sealed_events": 90211,
    "unsealed_events": 3,
    "last_sequence": 90211,
    "intact": true,
    "head": {"sequence": 90211, "hash": "…", "sealed_at": "…"}
  }
}
```

The top-level counts are those of `audit_events`; `unified_events` has those of
`unified_audit_events`. The top-level `intact` is false when either chain is
broken. `head` is the recorded head the chain was checked against; it is
null or absent until the first sweep after the upgrade to v282.

`intact: false` carries `break` (what is wrong, in a sentence) and
`break_event_id` (where; empty when the end of the chain is missing). `enabled: false` means no secret is configured: the
trail is readable and complete, and it carries no tamper evidence.

## Search

```go
func (s *Service) QueryEvents(ctx context.Context, query *AuditQuery) ([]ServiceAuditEvent, int, error)

type AuditQuery struct {
    StartTime, EndTime *time.Time
    EventType EventType; Category EventCategory
    ActorID, TargetID string; Outcome ServiceEventOutcome
    Offset, Limit int
}
```

Full-text search goes through Elasticsearch when it is configured
(`GET /events/search`); `QueryEvents` reads PostgreSQL, which is authoritative.

## WebSocket Streaming

```go
type EventStreamer struct { /* unexported fields */ }
func NewEventStreamer(logger *zap.Logger, service *Service, allowedOrigins []string) *EventStreamer

type StreamClient struct { ID string; Conn *websocket.Conn; Filters *StreamFilters }
type StreamFilters struct { EventTypes []EventType; Categories []EventCategory; ActorID string }
```

## Origin Validation

```go
type OriginValidator struct { /* unexported fields */ }
func NewOriginValidator(logger *zap.Logger, allowedOrigins []string, enableLogging bool) *OriginValidator
func (ov *OriginValidator) CheckOrigin(r *http.Request) bool
```

When no allowed origins are configured, enforces same-origin policy. Supports wildcard (`*`) entries.

## Compliance Reports

```go
type ComplianceReport struct { ID, Name string; Type ReportType; Framework string; Status ReportStatus; Summary ReportSummary; Findings []ReportFinding }
type ReportType string   // "soc2", "iso27001", "gdpr", "hipaa", "pci_dss", "custom"
type ReportStatus string // "pending", "generating", "completed", "failed"
```
