// Package audit — SIEM forwarder.
//
// Streams the unified audit trail to an external SIEM (Splunk, QRadar, Sentinel,
// Elastic, etc.) so enterprise scorecards can check the "streams to <SIEM>?" box.
// It pushes each row of audit_events and unified_audit_events (device and agent,
// proxy, overlay and kill-switch events) to a configured destination in the operator's chosen wire format:
//
//   - syslog  — RFC 5424 syslog over TCP (optionally TLS), one framed message per event.
//   - cef     — ArcSight Common Event Format, wrapped in an RFC 5424 syslog frame.
//   - hec     — Splunk HTTP Event Collector (JSON over HTTPS with a token).
//
// Delivery is at-least-once: a row is marked only once the destination accepted
// it, and an unmarked row is sent whenever it became visible, so a transaction
// that commits late loses nothing. The cost is possible re-delivery of the last
// batch — SIEMs dedupe on the event id we include. The signed heads of the hash
// chains go out through the same sink: see chain_head.go.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// SIEMConfig configures the forwarder. All fields come from environment
// variables (see SIEMConfigFromEnv). The forwarder is inert unless Enabled.
type SIEMConfig struct {
	Enabled bool
	// Format is one of "syslog", "cef", "hec".
	Format string
	// Endpoint is host:port for syslog/cef, or a full URL for hec
	// (e.g. https://splunk:8088/services/collector/event).
	Endpoint string
	// TLS enables TLS for the syslog/cef TCP connection (hec is always HTTPS
	// when the URL says so).
	TLS bool
	// InsecureSkipVerify skips TLS cert verification (self-signed dev SIEMs).
	InsecureSkipVerify bool
	// Token is the Splunk HEC authentication token (hec format only).
	Token string
	// Hostname is the syslog HOSTNAME field; defaults to the OS hostname.
	Hostname string
	// PollInterval is how often to check for new events. Defaults to 5s.
	PollInterval time.Duration
	// BatchSize bounds how many events are shipped per poll. Defaults to 200.
	BatchSize int
}

// SIEMConfigFromEnv builds the forwarder config from AUDIT_SIEM_* env vars.
func SIEMConfigFromEnv() SIEMConfig {
	c := SIEMConfig{
		Enabled:            strings.EqualFold(os.Getenv("AUDIT_SIEM_ENABLED"), "true"),
		Format:             strings.ToLower(strings.TrimSpace(os.Getenv("AUDIT_SIEM_FORMAT"))),
		Endpoint:           strings.TrimSpace(os.Getenv("AUDIT_SIEM_ENDPOINT")),
		TLS:                strings.EqualFold(os.Getenv("AUDIT_SIEM_TLS"), "true"),
		InsecureSkipVerify: strings.EqualFold(os.Getenv("AUDIT_SIEM_INSECURE_SKIP_VERIFY"), "true"),
		Token:              strings.TrimSpace(os.Getenv("AUDIT_SIEM_TOKEN")),
		Hostname:           strings.TrimSpace(os.Getenv("AUDIT_SIEM_HOSTNAME")),
	}
	if c.Format == "" {
		c.Format = "syslog"
	}
	if c.Hostname == "" {
		if h, err := os.Hostname(); err == nil {
			c.Hostname = h
		} else {
			c.Hostname = "openidx"
		}
	}
	c.PollInterval = 5 * time.Second
	if v := os.Getenv("AUDIT_SIEM_POLL_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.PollInterval = time.Duration(n) * time.Second
		}
	}
	c.BatchSize = 200
	if v := os.Getenv("AUDIT_SIEM_BATCH_SIZE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			c.BatchSize = n
		}
	}
	return c
}

// siemEvent is the subset of an audit row the forwarder ships.
type siemEvent struct {
	ID        string
	Timestamp time.Time
	OrgID     string
	ActorID   string
	ActorType string
	ActorIP   string
	TargetID  string
	Target    string
	EventType string
	Category  string
	Action    string
	Outcome   string
	Details   json.RawMessage
}

// siemSink delivers a batch of events, returning an error if the destination
// did not accept them (so the rows stay unmarked).
type siemSink interface {
	deliver(events []siemEvent) error
	Close() error
}

// StartSIEMForwarder launches the forwarder as a background goroutine. It is a
// no-op when disabled or misconfigured (logged once). The rows carry their own
// delivery mark, so restarts resume without gaps.
func (s *Service) StartSIEMForwarder(ctx context.Context) {
	cfg := SIEMConfigFromEnv()
	if !cfg.Enabled {
		return
	}
	if cfg.Endpoint == "" {
		s.logger.Error("SIEM forwarder enabled but AUDIT_SIEM_ENDPOINT is empty; not starting")
		return
	}
	if cfg.Format != "syslog" && cfg.Format != "cef" && cfg.Format != "hec" {
		s.logger.Error("SIEM forwarder: unsupported AUDIT_SIEM_FORMAT (want syslog|cef|hec)",
			zap.String("format", cfg.Format))
		return
	}
	f := &siemForwarder{svc: s, cfg: cfg, logger: s.logger.With(zap.String("component", "siem-forwarder"))}
	if err := f.ensureCursorTable(orgctx.WithBypassRLS(ctx)); err != nil {
		s.logger.Error("SIEM forwarder: cursor table init failed; not starting", zap.Error(err))
		return
	}
	f.logger.Info("SIEM forwarder starting",
		zap.String("format", cfg.Format), zap.String("endpoint", cfg.Endpoint),
		zap.Duration("poll", cfg.PollInterval), zap.Int("batch", cfg.BatchSize))
	go f.run(orgctx.WithBypassRLS(ctx))
}

type siemForwarder struct {
	svc    *Service
	cfg    SIEMConfig
	logger *zap.Logger
	sink   siemSink
}

func (f *siemForwarder) run(ctx context.Context) {
	ticker := time.NewTicker(f.cfg.PollInterval)
	defer ticker.Stop()
	defer func() {
		if f.sink != nil {
			_ = f.sink.Close()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := f.forwardBatch(ctx); err != nil {
				f.logger.Warn("SIEM forward batch failed; will retry", zap.Error(err))
				// Drop the sink so the next attempt reconnects (handles a SIEM
				// restart or a dropped TCP connection).
				if f.sink != nil {
					_ = f.sink.Close()
					f.sink = nil
				}
			}
		}
	}
}

// ensureCursorTable checks that the cursor migration has run.
//
// It used to CREATE the table. The service pool connects as openidx_app, which
// v53 created without DDL rights on the schema, so that statement always
// returned "permission denied for schema public" and every forwardBatch after
// it failed on a relation that does not exist. Migration v175 creates the table
// and seeds its single row; this reads it, so a forwarder started against an
// un-migrated database says so once instead of failing every poll.
func (f *siemForwarder) ensureCursorTable(ctx context.Context) error {
	var id int
	if err := f.svc.db.Pool.QueryRow(ctx,
		`SELECT id FROM siem_forward_cursor WHERE id = 1`).Scan(&id); err != nil {
		return fmt.Errorf("siem_forward_cursor is missing; run migrations (v175): %w", err)
	}
	return nil
}

// forwardBatch ships the next batch of undelivered events of each table and, on
// successful delivery, marks them.
//
// For audit_events it holds the cursor row for the whole batch.
//
// It did not, and every replica ran this ticker: audit-service ships at three
// replicas and autoscales to ten, so all of them read the same cursor, fetched
// the same events and delivered them. The data downstream is not wrong -- a
// SIEM dedupes on event id, which is also why a failure to mark them below
// is tolerated -- but the duplication is not free: SIEM products bill by ingest
// volume, so a customer paid the replica count times for the same audit feed,
// and the correlation rules on the far side saw every event three times.
//
// The lock is on the cursor row rather than through leader.RunPeriodic for the
// same reason as the metering rollup next door: leader election runs on Redis
// and lets every replica run when there is no client, and "the customer's SIEM
// bill triples whenever Redis is down" is not a degradation anyone would sign
// off on. SKIP LOCKED so a replica that cannot have the cursor skips its tick
// rather than queueing behind a batch and a network delivery.
//
// The delivery happens inside the transaction, which holds it open across a
// network send. That is the same trade the outbox relay makes and it lives
// inside the EVENT plane's idle_in_transaction budget (300s, task 2.4); a SIEM
// slow enough to breach it is one the forwarder should be shouting about.
//
// The two tables and the chain heads go out in a transaction each, so a failure
// on one does not send the one before it again.
func (f *siemForwarder) forwardBatch(ctx context.Context) error {
	for _, step := range []func(context.Context, pgx.Tx) error{
		f.forwardLockedBatch, f.forwardUnifiedBatch, f.forwardChainHeads,
	} {
		if err := f.svc.db.WithTx(ctx, func(tx pgx.Tx) error { return step(ctx, tx) }); err != nil {
			return err
		}
	}
	return nil
}

// forwardUnifiedBatch ships the oldest unified_audit_events rows not yet marked
// as delivered, and marks them.
//
// The mark is on the row because the Ziti and Guacamole imports write events
// dated in the past, which a (time, id) cursor would step over. The rows are
// locked for the delivery, so two replicas never hold the same one; SKIP LOCKED
// also passes over rows the chain sealer is writing, which the next poll takes.
// Writers only insert into this table, so no request waits for the SIEM.
func (f *siemForwarder) forwardUnifiedBatch(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `
        SELECT id, created_at, org_id::text, COALESCE(user_id::text,''),
               CASE WHEN user_id IS NULL THEN '' ELSE 'user' END, COALESCE(actor_ip,''),
               COALESCE(route_id::text, details->>'agent_id', ''),
               CASE WHEN route_id IS NOT NULL THEN 'route'
                    WHEN details->>'agent_id' IS NOT NULL THEN 'agent' ELSE '' END,
               event_type, source, event_type, COALESCE(details->>'outcome',''),
               COALESCE(details,'{}'::jsonb)
          FROM unified_audit_events
         WHERE siem_forwarded_at IS NULL
         ORDER BY created_at ASC, id ASC
         LIMIT $1
           FOR UPDATE SKIP LOCKED`, f.cfg.BatchSize)
	if err != nil {
		return fmt.Errorf("query unified events: %w", err)
	}
	batch, err := scanSIEMEvents(rows)
	if err != nil {
		return err
	}
	if len(batch) == 0 {
		return nil
	}
	if err := f.deliver(batch); err != nil {
		return err
	}
	ids := make([]string, len(batch))
	for i, e := range batch {
		ids[i] = e.ID
	}
	if _, err := tx.Exec(ctx,
		//orgscope:ignore install-wide SIEM delivery mark on the rows this transaction holds
		`UPDATE unified_audit_events SET siem_forwarded_at = NOW() WHERE id = ANY($1::uuid[])`, ids); err != nil {
		return fmt.Errorf("mark unified events as forwarded: %w", err)
	}
	f.logger.Debug("SIEM unified batch forwarded", zap.Int("count", len(batch)))
	return nil
}

// scanSIEMEvents reads the projection both forward queries share.
func scanSIEMEvents(rows pgx.Rows) ([]siemEvent, error) {
	defer rows.Close()
	var batch []siemEvent
	for rows.Next() {
		var e siemEvent
		var details []byte
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.OrgID, &e.ActorID, &e.ActorType,
			&e.ActorIP, &e.TargetID, &e.Target, &e.EventType, &e.Category, &e.Action,
			&e.Outcome, &details); err != nil {
			return nil, fmt.Errorf("scan event: %w", err)
		}
		e.Details = json.RawMessage(details)
		batch = append(batch, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read events: %w", err)
	}
	return batch, nil
}

// deliver sends a batch, connecting the sink first when there is none.
func (f *siemForwarder) deliver(batch []siemEvent) error {
	if f.sink == nil {
		sink, err := f.newSink()
		if err != nil {
			return fmt.Errorf("connect sink: %w", err)
		}
		f.sink = sink
	}
	if err := f.sink.deliver(batch); err != nil {
		return fmt.Errorf("deliver: %w", err)
	}
	return nil
}

// claimCursor takes the cursor row for this transaction, and reports false when
// another replica has it.
func (f *siemForwarder) claimCursor(ctx context.Context, tx pgx.Tx) (bool, error) {
	var id int
	//orgscope:ignore install-wide SIEM cursor claimed with FOR UPDATE SKIP LOCKED; one cursor row for the install
	err := tx.QueryRow(ctx,
		`SELECT id FROM siem_forward_cursor WHERE id = 1 FOR UPDATE SKIP LOCKED`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		// Another replica holds the cursor (the normal case), or the row is
		// missing -- which would mean the audit feed silently stops, so it is
		// reported rather than read as "nothing to forward".
		var exists bool
		//orgscope:ignore install-wide SIEM cursor presence check
		if cerr := tx.QueryRow(ctx,
			`SELECT EXISTS (SELECT 1 FROM siem_forward_cursor WHERE id = 1)`).Scan(&exists); cerr == nil && !exists {
			f.logger.Error("SIEM forward cursor row is missing; no audit events are being forwarded")
		}
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("claim cursor: %w", err)
	}
	return true, nil
}

// forwardLockedBatch ships the oldest audit_events rows not yet marked as
// delivered, and marks them.
//
// The cursor row is the claim, which a replica from before migration 282 takes
// too. That one reads its position as well, so the position keeps moving: it
// must not send what this one sent. It does not mark rows, so what it sends
// during a rolling update goes out once more from here; taking its position as
// proof of delivery would lose a row that committed behind it. The rows are not
// locked, unlike in forwardUnifiedBatch, because audit_events has other writers
// and they would wait for the SIEM.
func (f *siemForwarder) forwardLockedBatch(ctx context.Context, tx pgx.Tx) error {
	if held, err := f.claimCursor(ctx, tx); err != nil || !held {
		return err
	}
	rows, err := tx.Query(ctx, `
        SELECT id, timestamp, COALESCE(org_id::text,''), COALESCE(actor_id,''),
               COALESCE(actor_type,''), COALESCE(actor_ip,''), COALESCE(target_id,''),
               COALESCE(target_type,''), COALESCE(event_type,''), COALESCE(category,''),
               COALESCE(action,''), COALESCE(outcome,''), COALESCE(details,'{}'::jsonb)
          FROM audit_events
         WHERE siem_forwarded_at IS NULL
         ORDER BY timestamp ASC, id ASC
         LIMIT $1`, f.cfg.BatchSize)
	if err != nil {
		return fmt.Errorf("query events: %w", err)
	}
	batch, err := scanSIEMEvents(rows)
	if err != nil {
		return err
	}
	if len(batch) == 0 {
		return nil
	}
	if err := f.deliver(batch); err != nil {
		return err
	}

	ids := make([]string, len(batch))
	for i, e := range batch {
		ids[i] = e.ID
	}
	// Locked in the order the chain sealer writes them, so the two cannot
	// deadlock.
	if _, err := tx.Exec(ctx,
		//orgscope:ignore install-wide SIEM delivery mark on the rows just sent
		`UPDATE audit_events e SET siem_forwarded_at = NOW()
		   FROM (SELECT id FROM audit_events WHERE id = ANY($1::uuid[]) ORDER BY timestamp, id FOR UPDATE) sent
		  WHERE e.id = sent.id`, ids); err != nil {
		// Delivered but not marked: acceptable (at-least-once) — the next poll
		// re-delivers this batch, which SIEMs dedupe on event id.
		return fmt.Errorf("mark events as forwarded: %w", err)
	}
	last := batch[len(batch)-1]
	if _, err := tx.Exec(ctx,
		//orgscope:ignore install-wide SIEM cursor advance on the row this transaction holds
		`UPDATE siem_forward_cursor SET last_ts = $1, last_id = $2, updated_at = NOW()
		  WHERE id = 1 AND (last_ts, COALESCE(last_id, '00000000-0000-0000-0000-000000000000')) < ($1, $2::uuid)`,
		last.Timestamp, last.ID); err != nil {
		return fmt.Errorf("advance cursor: %w", err)
	}
	f.logger.Debug("SIEM batch forwarded", zap.Int("count", len(batch)))
	return nil
}

func (f *siemForwarder) newSink() (siemSink, error) {
	switch f.cfg.Format {
	case "hec":
		return newHECSink(f.cfg), nil
	default: // syslog / cef both use the TCP syslog framing
		return newSyslogSink(f.cfg)
	}
}
