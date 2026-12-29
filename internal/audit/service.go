// Package audit provides audit logging and compliance reporting
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	apperrors "github.com/openidx/openidx/internal/common/errors"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/leader"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// defaultOrgID is the fallback organization for audit writes that reach a code
// path without a resolved request org (the milestone runs with
// DefaultOrgFallback=on). Audit events must never be dropped, so the writer
// falls back to the default org rather than failing closed.
const defaultOrgID = "00000000-0000-0000-0000-000000000010"

// ServiceAuditEvent represents an audit log entry for the service layer
type ServiceAuditEvent struct {
	ID         string                 `json:"id"`
	Timestamp  time.Time              `json:"timestamp"`
	EventType  EventType              `json:"event_type"`
	Category   EventCategory          `json:"category"`
	Action     string                 `json:"action"`
	Outcome    ServiceEventOutcome    `json:"outcome"`
	ActorID    string                 `json:"actor_id,omitempty"`
	ActorType  string                 `json:"actor_type,omitempty"`
	ActorIP    string                 `json:"actor_ip,omitempty"`
	TargetID   string                 `json:"target_id,omitempty"`
	TargetType string                 `json:"target_type,omitempty"`
	ResourceID string                 `json:"resource_id,omitempty"`
	Details    map[string]interface{} `json:"details,omitempty"`
	SessionID  string                 `json:"session_id,omitempty"`
	RequestID  string                 `json:"request_id,omitempty"`
	// OrgID scopes the event to a tenant. Stamped by LogEvent so the
	// Elasticsearch document carries the org and audit search can filter by it.
	OrgID string `json:"org_id,omitempty"`
}

// EventType defines the type of audit event
type EventType string

const (
	EventTypeAuthentication  EventType = "authentication"
	EventTypeAuthorization   EventType = "authorization"
	EventTypeUserManagement  EventType = "user_management"
	EventTypeGroupManagement EventType = "group_management"
	EventTypeRoleManagement  EventType = "role_management"
	EventTypeConfiguration   EventType = "configuration"
	EventTypeDataAccess      EventType = "data_access"
	EventTypeSystem          EventType = "system"
)

// EventCategory defines the category of audit event
type EventCategory string

const (
	CategorySecurity    EventCategory = "security"
	CategoryCompliance  EventCategory = "compliance"
	CategoryOperational EventCategory = "operational"
	CategoryAccess      EventCategory = "access"
)

// ServiceEventOutcome defines the outcome of an event
type ServiceEventOutcome string

const (
	ServiceOutcomeSuccess ServiceEventOutcome = "success"
	ServiceOutcomeFailure ServiceEventOutcome = "failure"
	ServiceOutcomePending ServiceEventOutcome = "pending"
)

// AuditQuery defines parameters for querying audit logs
type AuditQuery struct {
	StartTime *time.Time          `json:"start_time,omitempty"`
	EndTime   *time.Time          `json:"end_time,omitempty"`
	EventType EventType           `json:"event_type,omitempty"`
	Category  EventCategory       `json:"category,omitempty"`
	ActorID   string              `json:"actor_id,omitempty"`
	TargetID  string              `json:"target_id,omitempty"`
	Outcome   ServiceEventOutcome `json:"outcome,omitempty"`
	Offset    int                 `json:"offset"`
	Limit     int                 `json:"limit"`

	// Cursor is the keyset position to resume from (task 2.5, keyset.go).
	// When set, Offset is ignored and the total count is NOT computed -- see
	// QueryEvents for why that is the point rather than a shortcut.
	Cursor *EventCursor `json:"-"`
}

// ComplianceReport represents a compliance report
type ComplianceReport struct {
	ID          string          `json:"id"`
	Name        string          `json:"name"`
	Type        ReportType      `json:"type"`
	Framework   string          `json:"framework"`
	Status      ReportStatus    `json:"status"`
	StartDate   time.Time       `json:"start_date"`
	EndDate     time.Time       `json:"end_date"`
	GeneratedAt time.Time       `json:"generated_at"`
	GeneratedBy string          `json:"generated_by"`
	Summary     ReportSummary   `json:"summary"`
	Findings    []ReportFinding `json:"findings,omitempty"`
}

// ReportType defines the type of compliance report
type ReportType string

const (
	ReportTypeSOC2     ReportType = "soc2"
	ReportTypeISO27001 ReportType = "iso27001"
	ReportTypeGDPR     ReportType = "gdpr"
	ReportTypeHIPAA    ReportType = "hipaa"
	ReportTypePCI      ReportType = "pci_dss"
	ReportTypeCustom   ReportType = "custom"
)

// known reports whether t is a type a report can be asked for by. The type
// becomes part of the download's file name.
func (t ReportType) known() bool {
	switch t {
	case ReportTypeSOC2, ReportTypeISO27001, ReportTypeGDPR, ReportTypeHIPAA, ReportTypePCI, ReportTypeCustom:
		return true
	}
	return false
}

// ReportStatus defines the status of a report
type ReportStatus string

const (
	ReportStatusPending    ReportStatus = "pending"
	ReportStatusGenerating ReportStatus = "generating"
	ReportStatusCompleted  ReportStatus = "completed"
	ReportStatusFailed     ReportStatus = "failed"
)

// ReportSummary contains summary statistics for a report
type ReportSummary struct {
	TotalControls   int `json:"total_controls"`
	PassedControls  int `json:"passed_controls"`
	FailedControls  int `json:"failed_controls"`
	PartialControls int `json:"partial_controls"`
	NotApplicable   int `json:"not_applicable"`
}

// ReportFinding represents a finding in a compliance report
type ReportFinding struct {
	ControlID   string `json:"control_id"`
	ControlName string `json:"control_name"`
	Status      string `json:"status"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// Service provides audit operations
type Service struct {
	db     *database.PostgresDB
	es     *database.ElasticsearchClient
	config *config.Config
	logger *zap.Logger

	// sealer chains audit rows into a per-org tamper-evident sequence. It is
	// nil when no AUDIT_CHAIN_SECRET is configured, and the verification
	// endpoint says so rather than reporting an intact chain over nothing.
	sealer *ChainSealer
}

// NewService creates a new audit service
func NewService(db *database.PostgresDB, es *database.ElasticsearchClient, cfg *config.Config, logger *zap.Logger) *Service {
	if logger == nil {
		panic("audit service logger cannot be nil")
	}
	svc := &Service{
		db:     db,
		es:     es,
		config: cfg,
		logger: logger.With(zap.String("service", "audit")),
	}
	// The hash chain runs only with a secret. A construction failure here is
	// not fatal -- an audit service that refuses to start would lose the trail
	// entirely, which is worse than a trail without tamper evidence -- but it
	// is loud, and ValidateProduction refuses a production start without the
	// secret, so the quiet case cannot happen where it matters.
	if cfg != nil && cfg.AuditChainSecret != "" && db != nil {
		sealer, err := NewChainSealer(db.Pool, cfg.AuditChainSecret, svc.logger)
		if err != nil {
			svc.logger.Error("audit hash chain disabled: sealer could not be built", zap.Error(err))
		} else {
			svc.sealer = sealer
		}
	}
	return svc
}

// StartChainSealer runs the audit hash-chain sealer until ctx is cancelled.
// It is a no-op when no AUDIT_CHAIN_SECRET is configured, and says so once
// rather than looking like a running control.
func (s *Service) StartChainSealer(ctx context.Context) {
	if s.sealer == nil {
		s.logger.Warn("audit hash chain is not running: AUDIT_CHAIN_SECRET is unset, so audit events carry no tamper evidence")
		return
	}
	interval := time.Minute
	if s.config != nil && s.config.AuditChainInterval > 0 {
		interval = s.config.AuditChainInterval
	}
	go s.sealer.Start(ctx, interval)
}

// handleVerifyChain answers whether this tenant's audit trail is intact.
func (s *Service) handleVerifyChain(c *gin.Context) {
	if s.sealer == nil {
		// Not an error: the honest answer to "is the chain intact" when there
		// is no chain is that there is no chain. Reporting intact:true over
		// zero sealed rows is the failure this endpoint exists to prevent.
		c.JSON(http.StatusOK, gin.H{
			"enabled": false,
			"detail":  "the audit hash chain is not configured; set AUDIT_CHAIN_SECRET to make this trail tamper-evident",
		})
		return
	}
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return
	}
	var known []ChainHead
	for _, v := range c.QueryArray("head") {
		h, err := ParseChainHead(v)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		known = append(known, h)
	}
	result, err := s.sealer.VerifyChain(c.Request.Context(), org.ID, known...)
	if err != nil {
		s.logger.Error("audit chain verification could not run", zap.Error(err))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not verify the audit chain"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"enabled":         true,
		"org_id":          result.OrgID,
		"sealed_events":   result.Sealed,
		"unsealed_events": result.Unsealed,
		"last_sequence":   result.LastSeq,
		"intact":          result.Intact,
		"break":           result.Break,
		"break_event_id":  result.BreakEventID,
		"head":            result.Head,
		"unified_events":  result.Unified,
	})
}

// auditIndexMapping defines the Elasticsearch index mapping for audit events
const auditIndexMapping = `{
	"mappings": {
		"properties": {
			"id":          { "type": "keyword" },
			"timestamp":   { "type": "date" },
			"event_type":  { "type": "keyword" },
			"category":    { "type": "keyword" },
			"action":      { "type": "text", "fields": { "keyword": { "type": "keyword" } } },
			"outcome":     { "type": "keyword" },
			"actor_id":    { "type": "keyword" },
			"actor_type":  { "type": "keyword" },
			"actor_ip":    { "type": "ip", "ignore_malformed": true },
			"target_id":   { "type": "keyword" },
			"target_type": { "type": "keyword" },
			"resource_id": { "type": "keyword" },
			"details":     { "type": "object", "enabled": true },
			"session_id":  { "type": "keyword" },
			"request_id":  { "type": "keyword" },
			"org_id":      { "type": "keyword" }
		}
	}
}`

// InitElasticsearch creates the audit_events index with proper mapping if it doesn't exist
func (s *Service) InitElasticsearch() error {
	if s.es == nil {
		return nil
	}
	if err := s.es.EnsureIndex("audit_events", auditIndexMapping); err != nil {
		s.logger.Warn("failed to ensure audit_events ES index", zap.Error(err))
		return err
	}
	s.logger.Info("elasticsearch audit_events index ready")
	return nil
}

// LogEvent logs an audit event to PostgreSQL and Elasticsearch
func (s *Service) LogEvent(ctx context.Context, event *ServiceAuditEvent) error {
	s.logger.Debug("Logging audit event",
		zap.String("event_type", string(event.EventType)),
		zap.String("action", event.Action))

	event.Timestamp = time.Now()

	// The id is the server's to assign, and until now nothing assigned it.
	//
	// audit_events.id is `uuid NOT NULL DEFAULT gen_random_uuid()`, and the
	// INSERT below names the column explicitly — so an event that arrives
	// without an id passed "" into a uuid column, Postgres refused it with
	// `invalid input syntax for type uuid`, and the endpoint answered 500.
	//
	// The only caller of POST /api/v1/audit/events in this product is
	// internal/access.logAuditEvent, and it has never sent an id. So every
	// audit event access-service emitted — every PAM credential reveal, every
	// entry created or deleted, every grant added, every proxy allow and deny —
	// was refused and dropped, on every install. The loss showed up as one
	// warning line in the emitting service's log and nowhere else.
	if strings.TrimSpace(event.ID) == "" {
		event.ID = uuid.New().String()
	}

	// Capture the org synchronously. Audit events must never be dropped, so an
	// unresolved org falls back to the default org rather than failing closed.
	orgID := defaultOrgID
	if org, oerr := orgctx.From(ctx); oerr == nil {
		orgID = org.ID
	}
	// Stamp the resolved org onto the event so the Elasticsearch document (which
	// is this marshaled struct) carries it — otherwise ES audit search cannot be
	// tenant-scoped and leaks across orgs.
	event.OrgID = orgID

	data, _ := json.Marshal(event)
	_, err := s.db.Pool.Exec(ctx, `
		INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome,
		                          actor_id, actor_type, actor_ip, target_id, target_type,
		                          resource_id, details, session_id, request_id, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
	`, event.ID, event.Timestamp, event.EventType, event.Category, event.Action, event.Outcome,
		event.ActorID, event.ActorType, event.ActorIP, event.TargetID, event.TargetType,
		event.ResourceID, data, event.SessionID, event.RequestID, orgID)

	// POSTGRESQL FIRST, AND ONLY THEN THE INDEX. audit_events in PostgreSQL is
	// the tamper-evident store -- v181 gave it chain_seq, prev_hash and
	// event_hash, and the sealer chains every row into a per-org sequence.
	// Elasticsearch holds a copy for search, and the console reads THAT one.
	//
	// The lag between them is one-way by construction: PostgreSQL may be ahead
	// of the index (the write below is fire-and-forget and the reconciler
	// backfills), but the index may never be ahead of PostgreSQL. A document
	// the record never accepted has no sequence number, no hash and no seal,
	// and chain verification walks only the rows that exist -- so it would
	// keep reporting the chain intact while the console showed an event the
	// chain says nothing about.
	//
	// UNTIL THIS RETURN EXISTED THE INDEX WRITE RAN REGARDLESS OF err. Two
	// ways that mattered, both measured in es_ordering_testdb_test.go:
	//
	//   - The id is the Elasticsearch DOCUMENT id and it arrives in the
	//     request body of POST /api/v1/audit/events, which took any caller
	//     then (it now takes only a service holding the internal token). The
	//     PRIMARY KEY on audit_events.id is the only thing in the system
	//     making that document id unique, so a caller supplying another
	//     tenant's event id got the INSERT refused and the index OVERWRITTEN.
	//   - No adversary needed: the comment above records an era when every
	//     audit event access-service emitted was refused because the id was
	//     empty. Seen from this side, that era shipped all of them to the
	//     index and none to the chain. A statement timeout -- which 2.4 set
	//     per plane, and which arrives under load -- is the same shape today.
	if err != nil {
		return err
	}

	// Best-effort, non-blocking. On success, stamp indexed_at so the reconciler
	// (StartESReconciler) doesn't backfill it; on failure the row stays
	// indexed_at IS NULL and the reconciler catches it — guaranteeing ES search
	// completeness without blocking the write path.
	if s.es != nil {
		esData := data // capture for goroutine
		eventID := event.ID
		go func() {
			if ierr := s.es.Index("audit_events", eventID, esData); ierr != nil {
				s.logger.Warn("failed to index audit event to ES (reconciler will backfill)",
					zap.String("event_id", eventID),
					zap.Error(ierr))
				return
			}
			bg := orgctx.WithBypassRLS(context.Background())
			if _, uerr := s.db.Pool.Exec(bg,
				//orgscope:ignore audit_events indexed-flag stamp by primary key under bypass-RLS (detached goroutine, no request org)
				`UPDATE audit_events SET indexed_at = NOW() WHERE id = $1`, eventID); uerr != nil {
				s.logger.Warn("failed to stamp audit indexed_at", zap.String("event_id", eventID), zap.Error(uerr))
			}
		}()
	}

	// err is nil past the return above; naming that rather than returning a
	// variable whose only possible value is nil.
	return nil
}

// StartESReconciler backfills audit_events rows that never reached Elasticsearch
// (the fire-and-forget index dropped, or ES was down). Every interval it indexes
// a batch of rows with indexed_at IS NULL that are older than a short grace, then
// stamps indexed_at. Runs under a bypass-RLS background context (cross-org
// maintenance). No-op when ES is unconfigured.
// LEADER-GATED, and it was not: this ran on a bare ticker in every replica, so
// each pass indexed the SAME five hundred documents once per replica and
// stamped indexed_at once per replica. Elasticsearch writes are idempotent by
// document id, so nothing was corrupted -- what it cost was N times the write
// load on the highest-volume path the product has, exactly when ES is already
// behind, which is the only time this reconciler has anything to do. audit-
// service ships at three replicas in production and autoscales to ten.
//
// rdb may be nil (no Redis configured), in which case leader.RunPeriodic runs
// every tick -- the single-replica behaviour, which is correct for a
// single-replica deployment.
func (s *Service) StartESReconciler(ctx context.Context, rdb *redis.Client) {
	if s.es == nil {
		return
	}
	ctx = orgctx.WithBypassRLS(ctx)
	leader.RunPeriodic(ctx, rdb, s.logger, "audit:es-reconciler", 60*time.Second, s.reconcileUnindexedToES)
}

func (s *Service) reconcileUnindexedToES(ctx context.Context) {
	// details holds the marshaled event = exactly the ES document written by LogEvent.
	//orgscope:ignore audit_events cross-org ES backfill under a bypass-RLS background context (reconciler)
	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, details FROM audit_events
		 WHERE indexed_at IS NULL AND timestamp < NOW() - INTERVAL '30 seconds'
		 ORDER BY timestamp
		 LIMIT 500`)
	if err != nil {
		s.logger.Warn("audit ES reconcile: query failed", zap.Error(err))
		return
	}
	type row struct {
		id   string
		data []byte
	}
	var batch []row
	for rows.Next() {
		var r row
		if scanErr := rows.Scan(&r.id, &r.data); scanErr == nil {
			batch = append(batch, r)
		}
	}
	rows.Close()

	var indexed int
	for _, r := range batch {
		if ierr := s.es.Index("audit_events", r.id, r.data); ierr != nil {
			continue // leave indexed_at NULL; next pass retries
		}
		if _, uerr := s.db.Pool.Exec(ctx,
			//orgscope:ignore audit_events indexed-flag stamp by primary key under the bypass-RLS reconciler
			`UPDATE audit_events SET indexed_at = NOW() WHERE id = $1`, r.id); uerr == nil {
			indexed++
		}
	}
	if indexed > 0 {
		s.logger.Info("audit ES reconcile: backfilled events", zap.Int("count", indexed))
	}
}

// QueryEvents queries audit events with filtering
func (s *Service) QueryEvents(ctx context.Context, query *AuditQuery) ([]ServiceAuditEvent, int, error) {
	s.logger.Debug("Querying audit events")

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	// Build dynamic query with filters
	baseQuery := `
		SELECT id, timestamp, event_type, category, action, outcome,
		       COALESCE(actor_id, ''), COALESCE(actor_type, ''), COALESCE(actor_ip, ''),
		       COALESCE(target_id, ''), COALESCE(target_type, ''),
		       COALESCE(resource_id, ''), COALESCE(details::text, '{}')::jsonb,
		       COALESCE(session_id, ''), COALESCE(request_id, '')
		FROM audit_events
		WHERE org_id = $1
	`
	countQuery := "SELECT COUNT(*) FROM audit_events WHERE org_id = $1"

	args := []interface{}{org.ID}
	countArgs := []interface{}{org.ID}
	argIndex := 2

	// Time range filtering
	if query.StartTime != nil {
		baseQuery += " AND timestamp >= $" + strconv.Itoa(argIndex)
		countQuery += " AND timestamp >= $" + strconv.Itoa(argIndex)
		args = append(args, *query.StartTime)
		countArgs = append(countArgs, *query.StartTime)
		argIndex++
	}

	if query.EndTime != nil {
		baseQuery += " AND timestamp <= $" + strconv.Itoa(argIndex)
		countQuery += " AND timestamp <= $" + strconv.Itoa(argIndex)
		args = append(args, *query.EndTime)
		countArgs = append(countArgs, *query.EndTime)
		argIndex++
	}

	// Event type filtering
	if query.EventType != "" {
		baseQuery += " AND event_type = $" + strconv.Itoa(argIndex)
		countQuery += " AND event_type = $" + strconv.Itoa(argIndex)
		args = append(args, query.EventType)
		countArgs = append(countArgs, query.EventType)
		argIndex++
	}

	// Category filtering
	if query.Category != "" {
		baseQuery += " AND category = $" + strconv.Itoa(argIndex)
		countQuery += " AND category = $" + strconv.Itoa(argIndex)
		args = append(args, query.Category)
		countArgs = append(countArgs, query.Category)
		argIndex++
	}

	// Outcome filtering
	if query.Outcome != "" {
		baseQuery += " AND outcome = $" + strconv.Itoa(argIndex)
		countQuery += " AND outcome = $" + strconv.Itoa(argIndex)
		args = append(args, query.Outcome)
		countArgs = append(countArgs, query.Outcome)
		argIndex++
	}

	// Actor ID filtering
	if query.ActorID != "" {
		baseQuery += " AND actor_id = $" + strconv.Itoa(argIndex)
		countQuery += " AND actor_id = $" + strconv.Itoa(argIndex)
		args = append(args, query.ActorID)
		countArgs = append(countArgs, query.ActorID)
		argIndex++
	}

	if query.TargetID != "" {
		baseQuery += " AND target_id = $" + strconv.Itoa(argIndex)
		countQuery += " AND target_id = $" + strconv.Itoa(argIndex)
		args = append(args, query.TargetID)
		countArgs = append(countArgs, query.TargetID)
		argIndex++
	}

	// THE COUNT IS THE OTHER HALF OF THE COST, and keyset paging does not
	// touch it. COUNT(*) over the same filters reads every matching row: on a
	// large table it is the expensive statement in this function whatever the
	// page number, so a cursor that fixed only the OFFSET would still leave
	// the deep-page budget blown. On the cursor path it is therefore not run
	// at all -- a caller paging by cursor is walking the log, not jumping to
	// page 1,000, and has no use for a total.
	//
	// The offset path keeps it exactly as it was: X-Total-Count is a published
	// header and the console reads it, so the old shape has to keep answering
	// the old way.
	var total int
	if query.Cursor == nil {
		if err = s.db.Pool.QueryRow(ctx, countQuery, countArgs...).Scan(&total); err != nil {
			return nil, 0, err
		}
	}

	// ORDER BY timestamp DESC alone is NOT a total order -- timestamp defaults
	// to NOW() and a burst writes several rows in the same microsecond, so tied
	// rows may come back in any order and not the same order twice. With OFFSET
	// paging that lets a row appear on two consecutive pages or on neither,
	// which on an audit log is the worst available wrong answer. id breaks the
	// tie and is also what the cursor resumes from.
	if query.Cursor != nil {
		baseQuery += " AND (timestamp, id) < ($" + strconv.Itoa(argIndex) + ", $" + strconv.Itoa(argIndex+1) + "::uuid)"
		args = append(args, query.Cursor.Timestamp, query.Cursor.ID)
		argIndex += 2
		baseQuery += " " + eventOrdering + " LIMIT $" + strconv.Itoa(argIndex)
		args = append(args, query.Limit)
	} else {
		baseQuery += " " + eventOrdering + " OFFSET $" + strconv.Itoa(argIndex) + " LIMIT $" + strconv.Itoa(argIndex+1)
		args = append(args, query.Offset, query.Limit)
	}

	rows, err := s.db.Pool.Query(ctx, baseQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var events []ServiceAuditEvent
	for rows.Next() {
		var e ServiceAuditEvent
		var details []byte
		if err := rows.Scan(
			&e.ID, &e.Timestamp, &e.EventType, &e.Category, &e.Action, &e.Outcome,
			&e.ActorID, &e.ActorType, &e.ActorIP, &e.TargetID, &e.TargetType,
			&e.ResourceID, &details, &e.SessionID, &e.RequestID,
		); err != nil {
			return nil, 0, err
		}
		if len(details) > 0 {
			if err := json.Unmarshal(details, &e.Details); err != nil {
				s.logger.Warn("Failed to parse audit event details", zap.String("event_id", e.ID), zap.Error(err))
			}
		}
		events = append(events, e)
	}
	// A read cut short must not look like the end of the log.
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	return events, total, nil
}

// An export reads the log in pages and stops at exportMaxEvents, which bounds
// the memory one request takes.
const (
	exportPageSize  = 5000
	exportMaxEvents = 100000
)

// exportEvents returns the events query matches, newest first, up to limit, and
// how many match in all.
func (s *Service) exportEvents(ctx context.Context, query AuditQuery, page, limit int) ([]ServiceAuditEvent, int, error) {
	query.Offset, query.Cursor, query.Limit = 0, nil, min(page, limit)
	events, total, err := s.QueryEvents(ctx, &query)
	for got := len(events); err == nil && got == query.Limit && len(events) < limit; {
		last := events[len(events)-1]
		query.Cursor = &EventCursor{Timestamp: last.Timestamp, ID: last.ID}
		query.Limit = min(page, limit-len(events))
		var more []ServiceAuditEvent
		more, _, err = s.QueryEvents(ctx, &query)
		got = len(more)
		events = append(events, more...)
	}
	return events, total, err
}

// GenerateComplianceReport generates a compliance report
func (s *Service) GenerateComplianceReport(ctx context.Context, reportType ReportType, startDate, endDate time.Time) (*ComplianceReport, error) {
	s.logger.Info("Generating compliance report",
		zap.String("type", string(reportType)),
		zap.Time("start_date", startDate),
		zap.Time("end_date", endDate))

	report := &ComplianceReport{
		ID:          generateUUID(),
		Type:        reportType,
		StartDate:   startDate,
		EndDate:     endDate,
		GeneratedAt: time.Now(),
		Status:      ReportStatusGenerating,
	}

	// Get framework name and controls based on report type
	switch reportType {
	case ReportTypeSOC2:
		report.Framework = "SOC 2 Type II"
		report.Name = "SOC 2 Compliance Report"
		findings, err := s.evaluateSOC2Controls(ctx, startDate, endDate)
		if err != nil {
			return nil, fmt.Errorf("SOC 2 controls: %w", err)
		}
		report.Findings = findings
	case ReportTypeISO27001:
		report.Framework = "ISO 27001:2022"
		report.Name = "ISO 27001 Compliance Report"
		report.Findings = s.evaluateISO27001Controls(ctx, startDate, endDate)
	case ReportTypeGDPR:
		report.Framework = "GDPR"
		report.Name = "GDPR Compliance Report"
		report.Findings = s.evaluateGDPRControls(ctx, startDate, endDate)
	case ReportTypeHIPAA:
		report.Framework = "HIPAA"
		report.Name = "HIPAA Compliance Report"
		report.Findings = s.evaluateHIPAAControls(ctx, startDate, endDate)
	case ReportTypePCI:
		report.Framework = "PCI-DSS v4.0"
		report.Name = "PCI-DSS Compliance Report"
		report.Findings = s.evaluatePCIDSSControls(ctx, startDate, endDate)
	default:
		report.Framework = "Custom"
		report.Name = "Custom Compliance Report"
		report.Findings = []ReportFinding{}
	}

	// Calculate summary
	report.Summary = s.calculateSummary(report.Findings)
	report.Status = ReportStatusCompleted

	// Store report in database
	if err := s.storeComplianceReport(ctx, report); err != nil {
		s.logger.Warn("Failed to store compliance report", zap.Error(err))
	}

	return report, nil
}

func (s *Service) evaluateSOC2Controls(ctx context.Context, startDate, endDate time.Time) ([]ReportFinding, error) {
	// These four counts are printed verbatim into the Evidence line of three
	// SOC 2 findings -- "%d/%d users have MFA enabled; %d failed auth attempts
	// in period". Each Scan error was discarded, so a query that could not run
	// wrote "0/0 users have MFA enabled" into a control's evidence, which reads
	// as a measured finding rather than a missing one. See metricquery.go.
	q := s.newMetricQuery(ctx)
	var totalEvents, failedAuth, mfaUsers, totalUsers int
	q.scan("audit events in period", &totalEvents,
		"SELECT COUNT(*) FROM audit_events WHERE timestamp BETWEEN $1 AND $2 AND org_id = $3", startDate, endDate, q.org())
	q.scan("failed authentications", &failedAuth,
		"SELECT COUNT(*) FROM audit_events WHERE event_type='authentication' AND outcome='failure' AND timestamp BETWEEN $1 AND $2 AND org_id = $3", startDate, endDate, q.org())
	q.scan("users with TOTP", &mfaUsers,
		"SELECT COUNT(*) FROM mfa_totp WHERE enabled = true AND org_id = $1", q.org())
	q.scan("enabled users", &totalUsers,
		"SELECT COUNT(*) FROM users WHERE enabled = true AND org_id = $1", q.org())
	if err := q.failed(); err != nil {
		return nil, err
	}

	cc61Status := s.evaluateAccessControlStatus(ctx, startDate, endDate)
	cc62Status := s.evaluateAuthenticationStatus(ctx, startDate, endDate)
	cc63Status := s.evaluateAccessRevocationStatus(ctx, startDate, endDate)
	cc72Status := s.evaluateMonitoringStatus(ctx, startDate, endDate)

	findings := []ReportFinding{
		{
			ControlID:   "CC6.1",
			ControlName: "Logical and Physical Access Controls",
			Status:      cc61Status,
			Evidence:    fmt.Sprintf("RBAC implemented; %d/%d users have MFA enabled; %d failed auth attempts in period", mfaUsers, totalUsers, failedAuth),
			Remediation: func() string {
				if cc61Status != "passed" {
					return "Review and remediate excessive failed access attempts"
				}
				return ""
			}(),
		},
		{
			ControlID:   "CC6.2",
			ControlName: "Prior to Access Authentication and Authorization",
			Status:      cc62Status,
			Evidence:    fmt.Sprintf("%d authentication events logged in period; %d failures detected", totalEvents, failedAuth),
			Remediation: func() string {
				if cc62Status != "passed" {
					return "Investigate high authentication failure rate"
				}
				return ""
			}(),
		},
		{
			ControlID:   "CC6.3",
			ControlName: "Access Removal",
			Status:      cc63Status,
			Evidence:    "User deprovisioning workflow active; access reviews conducted",
			Remediation: func() string {
				if cc63Status != "passed" {
					return "Ensure deprovisioning workflows are active for terminated users"
				}
				return ""
			}(),
		},
		{
			ControlID:   "CC7.2",
			ControlName: "System Monitoring Activities",
			Status:      cc72Status,
			Evidence:    fmt.Sprintf("Audit logging active; %d events recorded in period", totalEvents),
			Remediation: func() string {
				if cc72Status != "passed" {
					return "Ensure audit logging is enabled and capturing events"
				}
				return ""
			}(),
		},
		{
			ControlID:   "CC7.3",
			ControlName: "Evaluation of Security Events",
			Status:      s.evaluatePrivilegedAccessStatus(ctx, startDate, endDate),
			Evidence:    "Security event review process established; privileged access monitored",
			Remediation: "",
		},
		{
			ControlID:   "CC8.1",
			ControlName: "Changes to Infrastructure and Software",
			Status:      "passed",
			Evidence:    "Change management process documented; configuration changes audited",
			Remediation: "",
		},
	}

	return findings, nil
}

func (s *Service) evaluateISO27001Controls(ctx context.Context, startDate, endDate time.Time) []ReportFinding {
	return []ReportFinding{
		// A.9 Access Control
		{
			ControlID:   "A.9.1.1",
			ControlName: "Access Control Policy",
			Status:      "passed",
			Evidence:    "Access control policy documented and implemented",
		},
		{
			ControlID:   "A.9.2.1",
			ControlName: "User Registration and De-registration",
			Status:      s.evaluateAccessControlStatus(ctx, startDate, endDate),
			Evidence:    "User lifecycle management implemented via SCIM",
		},
		{
			ControlID:   "A.9.2.3",
			ControlName: "Management of Privileged Access Rights",
			Status:      s.evaluatePrivilegedAccessStatus(ctx, startDate, endDate),
			Evidence:    "Privileged access review process active",
		},
		{
			ControlID:   "A.9.4.1",
			ControlName: "Information Access Restriction",
			Status:      "passed",
			Evidence:    "Role-based access control implemented",
		},
		// A.12 Operations Security
		{
			ControlID:   "A.12.4.1",
			ControlName: "Event Logging",
			Status:      s.evaluateMonitoringStatus(ctx, startDate, endDate),
			Evidence:    "Comprehensive audit logging enabled",
		},
		{
			ControlID:   "A.12.4.3",
			ControlName: "Administrator and Operator Logs",
			Status:      "passed",
			Evidence:    "Admin actions logged and monitored",
		},
	}
}

func (s *Service) evaluateGDPRControls(ctx context.Context, startDate, endDate time.Time) []ReportFinding {
	return []ReportFinding{
		{
			ControlID:   "Art.5",
			ControlName: "Principles of Processing",
			Status:      "passed",
			Evidence:    "Data processing principles documented",
		},
		{
			ControlID:   "Art.25",
			ControlName: "Data Protection by Design",
			Status:      "passed",
			Evidence:    "Privacy by design principles implemented",
		},
		{
			ControlID:   "Art.30",
			ControlName: "Records of Processing Activities",
			Status:      s.evaluateMonitoringStatus(ctx, startDate, endDate),
			Evidence:    "Processing activities logged in audit system",
		},
		{
			ControlID:   "Art.32",
			ControlName: "Security of Processing",
			Status:      s.evaluateAuthenticationStatus(ctx, startDate, endDate),
			Evidence:    "Security measures implemented",
		},
	}
}

func (s *Service) evaluateHIPAAControls(ctx context.Context, startDate, endDate time.Time) []ReportFinding {
	return []ReportFinding{
		{
			ControlID:   "164.312(a)(1)",
			ControlName: "Access Control",
			Status:      s.evaluateAccessControlStatus(ctx, startDate, endDate),
			Evidence:    "Unique user identification implemented",
		},
		{
			ControlID:   "164.312(b)",
			ControlName: "Audit Controls",
			Status:      s.evaluateMonitoringStatus(ctx, startDate, endDate),
			Evidence:    "Audit logging mechanisms in place",
		},
		{
			ControlID:   "164.312(c)(1)",
			ControlName: "Integrity Controls",
			Status:      "passed",
			Evidence:    "Data integrity controls implemented",
		},
		{
			ControlID:   "164.312(d)",
			ControlName: "Person or Entity Authentication",
			Status:      s.evaluateAuthenticationStatus(ctx, startDate, endDate),
			Evidence:    "Multi-factor authentication available",
		},
	}
}

func (s *Service) evaluatePCIDSSControls(ctx context.Context, startDate, endDate time.Time) []ReportFinding {
	return []ReportFinding{
		{
			ControlID:   "7.1",
			ControlName: "Restrict Access to System Components",
			Status:      s.evaluateAccessControlStatus(ctx, startDate, endDate),
			Evidence:    "Access limited based on business need",
		},
		{
			ControlID:   "8.2",
			ControlName: "User Identification Management",
			Status:      "passed",
			Evidence:    "Unique IDs assigned to all users",
		},
		{
			ControlID:   "8.3",
			ControlName: "Strong Authentication",
			Status:      s.evaluateAuthenticationStatus(ctx, startDate, endDate),
			Evidence:    "MFA implemented for access",
		},
		{
			ControlID:   "10.2",
			ControlName: "Audit Logs Implementation",
			Status:      s.evaluateMonitoringStatus(ctx, startDate, endDate),
			Evidence:    "Audit logs capture required events",
		},
	}
}

func (s *Service) evaluateAccessControlStatus(ctx context.Context, startDate, endDate time.Time) string {
	org, _ := orgctx.From(ctx)
	// Check for any unauthorized access attempts
	var failedCount int
	err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE event_type = 'authorization'
		AND outcome = 'failure'
		AND timestamp BETWEEN $1 AND $2
		AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&failedCount)
	if err != nil {
		s.logger.Error("Failed to evaluate access control status", zap.Error(err))
		return "not_applicable"
	}

	if failedCount > 100 {
		return "partial"
	}
	return "passed"
}

func (s *Service) evaluateAuthenticationStatus(ctx context.Context, startDate, endDate time.Time) string {
	org, _ := orgctx.From(ctx)
	// Check authentication failure rate
	var totalAuth, failedAuth int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE event_type = 'authentication'
		AND timestamp BETWEEN $1 AND $2
		AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&totalAuth); err != nil {
		s.logger.Error("Failed to evaluate authentication status", zap.Error(err))
		return "not_applicable"
	}

	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE event_type = 'authentication'
		AND outcome = 'failure'
		AND timestamp BETWEEN $1 AND $2
		AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&failedAuth); err != nil {
		s.logger.Error("Failed to count failed auth events", zap.Error(err))
		return "not_applicable"
	}

	if totalAuth > 0 && float64(failedAuth)/float64(totalAuth) > 0.3 {
		return "failed"
	}
	if totalAuth > 0 && float64(failedAuth)/float64(totalAuth) > 0.1 {
		return "partial"
	}
	return "passed"
}

func (s *Service) evaluateAccessRevocationStatus(ctx context.Context, startDate, endDate time.Time) string {
	org, _ := orgctx.From(ctx)
	// Check if user deprovisioning is active
	var deactivatedCount int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE event_type = 'user_management'
		AND (action LIKE '%deactivate%' OR action LIKE '%disable%')
		AND timestamp BETWEEN $1 AND $2
		AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&deactivatedCount); err != nil {
		s.logger.Error("Failed to evaluate access revocation status", zap.Error(err))
		return "not_applicable"
	}

	if deactivatedCount == 0 {
		return "partial"
	}
	return "passed"
}

func (s *Service) evaluateMonitoringStatus(ctx context.Context, startDate, endDate time.Time) string {
	org, _ := orgctx.From(ctx)
	// Check if audit logging is working
	var eventCount int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE timestamp BETWEEN $1 AND $2
		AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&eventCount); err != nil {
		s.logger.Error("Failed to evaluate monitoring status", zap.Error(err))
		return "not_applicable"
	}

	if eventCount == 0 {
		return "failed"
	}
	return "passed"
}

func (s *Service) evaluatePrivilegedAccessStatus(ctx context.Context, startDate, endDate time.Time) string {
	org, _ := orgctx.From(ctx)
	// Check privileged access management
	var privilegedEvents int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE event_type = 'role_management'
		AND timestamp BETWEEN $1 AND $2
		AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&privilegedEvents); err != nil {
		s.logger.Error("Failed to evaluate privileged access status", zap.Error(err))
		return "not_applicable"
	}

	if privilegedEvents == 0 {
		return "partial"
	}
	return "passed"
}

func (s *Service) calculateSummary(findings []ReportFinding) ReportSummary {
	summary := ReportSummary{
		TotalControls: len(findings),
	}

	for _, f := range findings {
		switch f.Status {
		case "passed":
			summary.PassedControls++
		case "failed":
			summary.FailedControls++
		case "partial":
			summary.PartialControls++
		case "not_applicable":
			summary.NotApplicable++
		}
	}

	return summary
}

func (s *Service) storeComplianceReport(ctx context.Context, report *ComplianceReport) error {
	org, err := orgctx.From(ctx)
	if err != nil {
		return err
	}

	summaryJSON, err := json.Marshal(report.Summary)
	if err != nil {
		return fmt.Errorf("failed to marshal summary: %w", err)
	}
	findingsJSON, err := json.Marshal(report.Findings)
	if err != nil {
		return fmt.Errorf("failed to marshal findings: %w", err)
	}

	_, execErr := s.db.Pool.Exec(ctx, `
		INSERT INTO compliance_reports (id, type, framework, name, status, start_date, end_date, generated_at, summary, findings, org_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
	`, report.ID, report.Type, report.Framework, report.Name, report.Status,
		report.StartDate, report.EndDate, report.GeneratedAt, summaryJSON, findingsJSON, org.ID)

	return execErr
}

func generateUUID() string {
	return uuid.New().String()
}

// GetEventStatistics returns statistics about audit events
func (s *Service) GetEventStatistics(ctx context.Context, startDate, endDate time.Time) (map[string]interface{}, error) {
	stats := map[string]interface{}{
		"total_events":      0,
		"by_type":           map[string]int{},
		"by_outcome":        map[string]int{},
		"by_category":       map[string]int{},
		"events_per_day":    []map[string]interface{}{},
		"failed_auth_count": 0,
		"success_rate":      0.0,
	}

	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}

	// Get total events in time range
	var totalEvents int
	err = s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE timestamp BETWEEN $1 AND $2 AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&totalEvents)
	if err != nil {
		return nil, err
	}
	stats["total_events"] = totalEvents

	// Get events by type
	byType := map[string]int{}
	rows, err := s.db.Pool.Query(ctx, `
		SELECT event_type, COUNT(*) as count
		FROM audit_events
		WHERE timestamp BETWEEN $1 AND $2 AND org_id = $3
		GROUP BY event_type
	`, startDate, endDate, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var eventType string
		var count int
		if err := rows.Scan(&eventType, &count); err != nil {
			s.logger.Error("Failed to scan event type row", zap.Error(err))
			continue
		}
		byType[eventType] = count
	}
	rows.Close()
	stats["by_type"] = byType

	// Get events by outcome
	byOutcome := map[string]int{}
	rows, err = s.db.Pool.Query(ctx, `
		SELECT outcome, COUNT(*) as count
		FROM audit_events
		WHERE timestamp BETWEEN $1 AND $2 AND org_id = $3
		GROUP BY outcome
	`, startDate, endDate, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var outcome string
		var count int
		if err := rows.Scan(&outcome, &count); err != nil {
			s.logger.Error("Failed to scan outcome row", zap.Error(err))
			continue
		}
		byOutcome[outcome] = count
	}
	rows.Close()
	stats["by_outcome"] = byOutcome

	// Get events by category
	byCategory := map[string]int{}
	rows, err = s.db.Pool.Query(ctx, `
		SELECT category, COUNT(*) as count
		FROM audit_events
		WHERE timestamp BETWEEN $1 AND $2 AND org_id = $3
		GROUP BY category
	`, startDate, endDate, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var category string
		var count int
		if err := rows.Scan(&category, &count); err != nil {
			s.logger.Error("Failed to scan category row", zap.Error(err))
			continue
		}
		byCategory[category] = count
	}
	rows.Close()
	stats["by_category"] = byCategory

	// Get events per day for charts
	eventsPerDay := []map[string]interface{}{}
	rows, err = s.db.Pool.Query(ctx, `
		SELECT DATE(timestamp) as day, COUNT(*) as count
		FROM audit_events
		WHERE timestamp BETWEEN $1 AND $2 AND org_id = $3
		GROUP BY DATE(timestamp)
		ORDER BY day
	`, startDate, endDate, org.ID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var day time.Time
		var count int
		if err := rows.Scan(&day, &count); err != nil {
			s.logger.Error("Failed to scan events per day row", zap.Error(err))
			continue
		}
		eventsPerDay = append(eventsPerDay, map[string]interface{}{
			"date":  day.Format("2006-01-02"),
			"count": count,
		})
	}
	rows.Close()
	stats["events_per_day"] = eventsPerDay

	// Get failed authentication count. GetEventStatistics already returns an
	// error, and every other read in it is checked; this one was not, so a
	// broken query reported "0 failed authentications" on the security
	// dashboard -- the reading an operator takes as "no attack in progress".
	var failedAuthCount int
	if err := s.db.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE event_type = 'authentication'
		AND outcome = 'failure'
		AND timestamp BETWEEN $1 AND $2
		AND org_id = $3
	`, startDate, endDate, org.ID).Scan(&failedAuthCount); err != nil {
		return nil, fmt.Errorf("failed authentication count: %w", err)
	}
	stats["failed_auth_count"] = failedAuthCount

	// Calculate success rate
	if totalEvents > 0 {
		successCount := byOutcome["success"]
		stats["success_rate"] = float64(successCount) / float64(totalEvents) * 100
	}

	return stats, nil
}

// ListComplianceReports lists all compliance reports
func (s *Service) ListComplianceReports(ctx context.Context, offset, limit int) ([]ComplianceReport, int, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, 0, err
	}

	var total int
	err = s.db.Pool.QueryRow(ctx, "SELECT COUNT(*) FROM compliance_reports WHERE org_id = $1", org.ID).Scan(&total)
	if err != nil {
		// Table might not exist yet
		return []ComplianceReport{}, 0, nil
	}

	rows, err := s.db.Pool.Query(ctx, `
		SELECT id, type, framework, name, status, start_date, end_date, generated_at, summary, findings
		FROM compliance_reports
		WHERE org_id = $1
		-- Same tie-break, same reason as report_exports above: a batch of
		-- reports generated together shares generated_at, and a tie with no
		-- second key can show a report twice or not at all.
		ORDER BY generated_at DESC, id DESC
		OFFSET $2 LIMIT $3
	`, org.ID, offset, limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var reports []ComplianceReport
	for rows.Next() {
		var r ComplianceReport
		var summaryJSON, findingsJSON []byte
		if err := rows.Scan(
			&r.ID, &r.Type, &r.Framework, &r.Name, &r.Status,
			&r.StartDate, &r.EndDate, &r.GeneratedAt, &summaryJSON, &findingsJSON,
		); err != nil {
			return nil, 0, err
		}
		if len(summaryJSON) > 0 {
			if err := json.Unmarshal(summaryJSON, &r.Summary); err != nil {
				s.logger.Warn("Failed to parse report summary", zap.String("report_id", r.ID), zap.Error(err))
			}
		}
		if len(findingsJSON) > 0 {
			if err := json.Unmarshal(findingsJSON, &r.Findings); err != nil {
				s.logger.Warn("Failed to parse report findings", zap.String("report_id", r.ID), zap.Error(err))
			}
		}
		reports = append(reports, r)
	}

	return reports, total, nil
}

// GetComplianceReport retrieves a compliance report by ID
func (s *Service) GetComplianceReport(ctx context.Context, reportID string) (*ComplianceReport, error) {
	org, err := orgctx.From(ctx)
	if err != nil {
		return nil, err
	}
	var r ComplianceReport
	var summaryJSON, findingsJSON []byte
	err = s.db.Pool.QueryRow(ctx, `
		SELECT id, type, framework, name, status, start_date, end_date, generated_at, summary, findings
		FROM compliance_reports WHERE id = $1 AND org_id = $2
	`, reportID, org.ID).Scan(
		&r.ID, &r.Type, &r.Framework, &r.Name, &r.Status,
		&r.StartDate, &r.EndDate, &r.GeneratedAt, &summaryJSON, &findingsJSON,
	)
	if err != nil {
		return nil, err
	}
	json.Unmarshal(summaryJSON, &r.Summary)
	json.Unmarshal(findingsJSON, &r.Findings)
	return &r, nil
}

// RegisterRoutes registers the audit REST routes. extraMiddleware (e.g. the JWT
// auth middleware) is applied to the whole /api/v1/audit group — the audit trail
// is sensitive security data and MUST NOT be readable/exportable unauthenticated.
func RegisterRoutes(router *gin.Engine, svc *Service, extraMiddleware ...gin.HandlerFunc) {
	// Ingestion endpoint — the internal, server-to-server audit WRITE path
	// (access-service posts proxy and PAM events here with no user token). It
	// is outside the user-authenticated group because no user is behind it,
	// and inside requireInternalService: only an OpenIDX service holding the
	// internal service token may write an event. See ingest_auth.go.
	ingest := router.Group("/api/v1/audit")
	ingest.POST("/events", svc.requireInternalService(), svc.handleLogEvent)

	// Everything else reads/exports the audit trail (sensitive security data) and
	// MUST be authenticated. extraMiddleware carries the JWT auth middleware;
	// behind it, only a role holding audit:read gets through (reader_gate.go).
	audit := router.Group("/api/v1/audit")
	for _, mw := range extraMiddleware {
		audit.Use(mw)
	}
	audit.Use(svc.requireAuditReader())
	{
		// Events (read)
		audit.GET("/events", svc.handleListEvents)
		audit.GET("/events/:id", svc.handleGetEvent)
		audit.GET("/events/search", svc.handleSearchEvents)
		// The event types this tenant's trail actually contains, so the
		// console's filter offers what is there instead of a list copied from
		// constants that six of eight nothing writes. See event_types.go.
		audit.GET("/event-types", svc.handleEventTypes)

		// Tamper evidence. The product publishes a claim that this trail is
		// hash-chained; this is where an auditor -- or the tenant -- checks it
		// rather than taking the claim on faith. See chain.go.
		audit.GET("/chain/verify", svc.handleVerifyChain)

		// Statistics
		audit.GET("/statistics", svc.handleGetStatistics)

		// Usage metering (Wave A4): Ziti fabric usage rollup for billing/reporting.
		audit.GET("/usage", svc.handleGetUsage)

		// Reports
		audit.GET("/reports", svc.handleListReports)
		audit.POST("/reports", svc.handleGenerateReport)
		audit.GET("/reports/:id", svc.handleGetReport)
		audit.GET("/reports/:id/download", svc.handleDownloadReport)

		// Export
		audit.POST("/export", svc.handleExportEvents)

		// Enhanced compliance reports (Phase 12)
		audit.POST("/reports/soc2-detailed", svc.handleGenerateSOC2DetailedV2)
		audit.POST("/reports/iso27001-detailed", svc.handleGenerateISO27001DetailedV2)
		// GDPR metrics report (consent / DSAR / deletion metrics) — the
		// handler existed but was never routed, so the GDPR Art.7 consent
		// view was unreachable.
		audit.POST("/reports/gdpr-detailed", svc.handleGenerateGDPRReport)
		audit.GET("/reports/:id/evidence", svc.handleDownloadEvidence)
	}
}

// handleSearchEvents performs full-text search over audit events via Elasticsearch
func (s *Service) handleSearchEvents(c *gin.Context) {
	if s.es == nil {
		c.JSON(503, gin.H{"error": "elasticsearch not available"})
		return
	}

	// Scope the search to the caller's tenant. The org is derived from the
	// request context (the resolved tenant), never a client-supplied parameter,
	// so it cannot be spoofed to read another org's audit trail. Fail closed.
	org, oerr := orgctx.From(c.Request.Context())
	if oerr != nil {
		c.JSON(403, gin.H{"error": "organization context required"})
		return
	}

	q := c.Query("q")
	from := c.Query("from")
	to := c.Query("to")
	actorID := c.Query("actor_id")
	eventType := c.Query("event_type")

	// Build ES bool query
	must := []map[string]interface{}{}
	filter := []map[string]interface{}{}

	if q != "" {
		must = append(must, map[string]interface{}{
			"multi_match": map[string]interface{}{
				"query":  q,
				"fields": []string{"action", "actor_id", "target_id", "resource_id", "event_type"},
			},
		})
	}

	if actorID != "" {
		filter = append(filter, map[string]interface{}{
			"term": map[string]interface{}{"actor_id": actorID},
		})
	}
	if eventType != "" {
		filter = append(filter, map[string]interface{}{
			"term": map[string]interface{}{"event_type": eventType},
		})
	}

	timeRange := map[string]interface{}{}
	if from != "" {
		timeRange["gte"] = from
	}
	if to != "" {
		timeRange["lte"] = to
	}
	if len(timeRange) > 0 {
		filter = append(filter, map[string]interface{}{
			"range": map[string]interface{}{"timestamp": timeRange},
		})
	}

	// Mandatory tenant filter — always applied regardless of the query params.
	filter = append(filter, map[string]interface{}{
		"term": map[string]interface{}{"org_id": org.ID},
	})

	if len(must) == 0 {
		must = append(must, map[string]interface{}{"match_all": map[string]interface{}{}})
	}

	query := map[string]interface{}{
		"query": map[string]interface{}{
			"bool": map[string]interface{}{
				"must":   must,
				"filter": filter,
			},
		},
		"sort": []map[string]interface{}{
			{"timestamp": map[string]interface{}{"order": "desc"}},
		},
		"size": 100,
	}

	queryBytes, _ := json.Marshal(query)
	body, err := s.es.Search("audit_events", strings.NewReader(string(queryBytes)))
	if err != nil {
		s.logger.Error("ES search failed", zap.Error(err))
		c.JSON(500, gin.H{"error": "search failed"})
		return
	}

	var esResp database.EsSearchResponse
	if err := json.Unmarshal(body, &esResp); err != nil {
		c.JSON(500, gin.H{"error": "failed to parse search results"})
		return
	}

	events := make([]json.RawMessage, 0, len(esResp.Hits.Hits))
	for _, hit := range esResp.Hits.Hits {
		events = append(events, hit.Source)
	}

	c.JSON(200, gin.H{
		"total":  esResp.Hits.Total.Value,
		"events": events,
	})
}

// HTTP Handlers

func (s *Service) handleListEvents(c *gin.Context) {
	query := &AuditQuery{
		Offset: 0,
		Limit:  50,
	}

	// A cursor supersedes offset (task 2.5). A BAD cursor is refused rather
	// than ignored: falling back to offset 0 would hand the caller a page they
	// have already read and call it the next one, which on an audit log is a
	// silently wrong answer rather than an error.
	if raw := c.Query("cursor"); raw != "" {
		cur, err := DecodeEventCursor(raw)
		if err != nil {
			c.JSON(400, gin.H{"error": "invalid cursor", "detail": err.Error()})
			return
		}
		query.Cursor = &cur
	}

	// Parse offset and limit
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil {
			query.Offset = parsed
		}
	}
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			query.Limit = parsed
		}
	}

	// Parse time range (RFC3339 format)
	if start := c.Query("start_time"); start != "" {
		if t, err := time.Parse(time.RFC3339, start); err == nil {
			query.StartTime = &t
		}
	}
	if end := c.Query("end_time"); end != "" {
		if t, err := time.Parse(time.RFC3339, end); err == nil {
			query.EndTime = &t
		}
	}

	// Parse date range (YYYY-MM-DD format, same as statistics endpoint)
	if start := c.Query("start"); start != "" && query.StartTime == nil {
		if t, err := time.Parse("2006-01-02", start); err == nil {
			query.StartTime = &t
		}
	}
	if end := c.Query("end"); end != "" && query.EndTime == nil {
		if t, err := time.Parse("2006-01-02", end); err == nil {
			endOfDay := t.Add(24*time.Hour - time.Second)
			query.EndTime = &endOfDay
		}
	}

	// Parse filters
	if eventType := c.Query("event_type"); eventType != "" {
		query.EventType = EventType(eventType)
	}
	if category := c.Query("category"); category != "" {
		query.Category = EventCategory(category)
	}
	if outcome := c.Query("outcome"); outcome != "" {
		query.Outcome = ServiceEventOutcome(outcome)
	}
	if actorID := c.Query("actor_id"); actorID != "" {
		query.ActorID = actorID
	}
	if targetID := c.Query("target_id"); targetID != "" {
		query.TargetID = targetID
	}

	events, total, err := s.QueryEvents(c.Request.Context(), query)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("list events", err), s.logger)
		return
	}

	// The next cursor, when there is a next page to point at. A full page is
	// the signal: a short page means the caller has reached the end, and
	// handing back a cursor there would invite one more round trip for nothing.
	if len(events) == query.Limit && len(events) > 0 {
		last := events[len(events)-1]
		c.Header("X-Next-Cursor", EventCursor{Timestamp: last.Timestamp, ID: last.ID}.Encode())
	}

	// The offset path keeps its published header verbatim. On the cursor path
	// no count was computed, so the header is omitted rather than sent as a
	// zero -- an audit list that reports "0 total" while returning rows is a
	// worse answer than no header at all.
	if query.Cursor == nil {
		c.Header("X-Total-Count", strconv.Itoa(total))
	}
	c.JSON(200, events)
}

func (s *Service) handleLogEvent(c *gin.Context) {
	var event ServiceAuditEvent
	if err := c.ShouldBindJSON(&event); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if err := s.LogEvent(c.Request.Context(), &event); err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("log event", err), s.logger)
		return
	}

	c.JSON(201, event)
}

func (s *Service) handleGetEvent(c *gin.Context) {
	eventID := c.Param("id")
	org, err := orgctx.From(c.Request.Context())
	if err != nil {
		c.JSON(403, gin.H{"error": "organization context required"})
		return
	}
	var e ServiceAuditEvent
	var details []byte
	err = s.db.Pool.QueryRow(c.Request.Context(), `
		SELECT id, timestamp, event_type, category, action, outcome,
		       COALESCE(actor_id, ''), COALESCE(actor_type, ''), COALESCE(actor_ip, ''),
		       COALESCE(target_id, ''), COALESCE(target_type, ''),
		       COALESCE(resource_id, ''), COALESCE(details::text, '{}')::jsonb,
		       COALESCE(session_id, ''), COALESCE(request_id, '')
		FROM audit_events WHERE id = $1 AND org_id = $2
	`, eventID, org.ID).Scan(
		&e.ID, &e.Timestamp, &e.EventType, &e.Category, &e.Action, &e.Outcome,
		&e.ActorID, &e.ActorType, &e.ActorIP, &e.TargetID, &e.TargetType,
		&e.ResourceID, &details, &e.SessionID, &e.RequestID,
	)
	if err != nil {
		c.JSON(404, gin.H{"error": "event not found"})
		return
	}
	json.Unmarshal(details, &e.Details)
	c.JSON(200, e)
}

func (s *Service) handleGetStatistics(c *gin.Context) {
	now := time.Now()
	startDate := now.AddDate(0, 0, -30)

	// Parse custom date range
	if start := c.Query("start"); start != "" {
		if t, err := time.Parse("2006-01-02", start); err == nil {
			startDate = t
		}
	}
	endDate := now
	if end := c.Query("end"); end != "" {
		if t, err := time.Parse("2006-01-02", end); err == nil {
			endDate = t.Add(24*time.Hour - time.Second) // End of day
		}
	}

	stats, err := s.GetEventStatistics(c.Request.Context(), startDate, endDate)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("get statistics", err), s.logger)
		return
	}

	c.JSON(200, stats)
}

func (s *Service) handleListReports(c *gin.Context) {
	offset := 0
	if o := c.Query("offset"); o != "" {
		if parsed, err := strconv.Atoi(o); err == nil {
			offset = parsed
		}
	}
	limit := 20
	if l := c.Query("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil {
			limit = parsed
		}
	}

	reports, total, err := s.ListComplianceReports(c.Request.Context(), offset, limit)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("list reports", err), s.logger)
		return
	}

	c.Header("X-Total-Count", strconv.Itoa(total))
	c.JSON(200, reports)
}

func (s *Service) handleGenerateReport(c *gin.Context) {
	var req struct {
		Type      ReportType `json:"type"`
		StartDate time.Time  `json:"start_date"`
		EndDate   time.Time  `json:"end_date"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	if !req.Type.known() {
		c.JSON(400, gin.H{"error": "unknown report type"})
		return
	}

	report, err := s.GenerateComplianceReport(c.Request.Context(), req.Type, req.StartDate, req.EndDate)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("generate report", err), s.logger)
		return
	}

	c.JSON(201, report)
}

func (s *Service) handleGetReport(c *gin.Context) {
	report, err := s.GetComplianceReport(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(404, gin.H{"error": "report not found"})
		return
	}
	c.JSON(200, report)
}

func (s *Service) handleDownloadReport(c *gin.Context) {
	report, err := s.GetComplianceReport(c.Request.Context(), c.Param("id"))
	if err != nil {
		c.JSON(404, gin.H{"error": "report not found"})
		return
	}

	// Generate CSV format for simplicity (PDF would require external library)
	format := c.Query("format")
	if format == "" {
		format = "csv"
	}

	var content strings.Builder
	if format == "csv" {
		// CSV Header
		content.WriteString("Control ID,Control Name,Status,Evidence,Remediation\n")

		// CSV Data
		for _, finding := range report.Findings {
			fmt.Fprintf(&content, "%s,%s,%s,%s,%s\n",
				escapeCSV(finding.ControlID),
				escapeCSV(finding.ControlName),
				escapeCSV(finding.Status),
				escapeCSV(finding.Evidence),
				escapeCSV(finding.Remediation))
		}

		// A report stored before the type was checked may carry any text.
		name := report.Type
		if !name.known() {
			name = ReportTypeCustom
		}
		c.Header("Content-Type", "text/csv; charset=utf-8")
		c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s_%s.csv", name, report.GeneratedAt.Format("2006-01-02")))
		c.String(200, content.String())
	} else {
		// Return JSON for other formats
		c.JSON(200, report)
	}
}

func (s *Service) handleExportEvents(c *gin.Context) {
	var req struct {
		StartTime *time.Time          `json:"start_time"`
		EndTime   *time.Time          `json:"end_time"`
		EventType EventType           `json:"event_type"`
		Category  EventCategory       `json:"category"`
		Outcome   ServiceEventOutcome `json:"outcome"`
		Format    string              `json:"format"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		// Use query params as fallback
		if st := c.Query("start_time"); st != "" {
			if t, err := time.Parse(time.RFC3339, st); err == nil {
				req.StartTime = &t
			}
		}
		if et := c.Query("end_time"); et != "" {
			if t, err := time.Parse(time.RFC3339, et); err == nil {
				req.EndTime = &t
			}
		}
		req.EventType = EventType(c.Query("event_type"))
		req.Category = EventCategory(c.Query("category"))
		req.Outcome = ServiceEventOutcome(c.Query("outcome"))
		req.Format = c.Query("format")
	}

	events, total, err := s.exportEvents(c.Request.Context(), AuditQuery{
		StartTime: req.StartTime,
		EndTime:   req.EndTime,
		EventType: req.EventType,
		Category:  req.Category,
		Outcome:   req.Outcome,
	}, exportPageSize, exportMaxEvents)
	if err != nil {
		apperrors.HandleErrorWithLogger(c, apperrors.Internal("export events", err), s.logger)
		return
	}

	// Generate CSV
	var content strings.Builder
	content.WriteString("ID,Timestamp,Event Type,Category,Action,Outcome,Actor ID,Actor IP,Target ID,Target Type\n")

	for _, e := range events {
		fmt.Fprintf(&content, "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n",
			escapeCSV(e.ID),
			e.Timestamp.Format(time.RFC3339),
			escapeCSV(string(e.EventType)),
			escapeCSV(string(e.Category)),
			escapeCSV(e.Action),
			escapeCSV(string(e.Outcome)),
			escapeCSV(e.ActorID),
			escapeCSV(e.ActorIP),
			escapeCSV(e.TargetID),
			escapeCSV(e.TargetType))
	}

	c.Header("Content-Type", "text/csv; charset=utf-8")
	// How many matched, and how many of them are in the file: the caller must be
	// able to say that an export is not the whole answer.
	c.Header("X-Total-Count", strconv.Itoa(total))
	c.Header("X-Exported-Count", strconv.Itoa(len(events)))
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=audit_events_%s.csv", time.Now().Format("2006-01-02")))
	c.String(200, content.String())
}

func escapeCSV(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return "\"" + strings.ReplaceAll(s, "\"", "\"\"") + "\""
	}
	return s
}
