package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// unified_audit_events is chained and forwarded by the code that does it for
// audit_events (v282). These run on the real schema.

const chRoute = "77777777-0000-0000-0000-0000000000d1"

// unifiedEvent writes one row the way the access service does, `age` old.
func (f *chainFixture) unifiedEvent(org, eventType string, age time.Duration) string {
	f.t.Helper()
	var id string
	err := f.db.Pool.QueryRow(f.ctx,
		`INSERT INTO unified_audit_events (org_id, source, event_type, user_id, route_id, actor_ip, details, created_at)
		 VALUES ($1, 'access-service', $2, $3, $4, '198.51.100.7',
		         '{"agent_id":"agent-1","outcome":"success"}', $5)
		 RETURNING id::text`, org, eventType, chUser, chRoute, time.Now().Add(-age)).Scan(&id)
	require.NoError(f.t, err)
	return id
}

func TestAnAlteredClientEventBreaksTheChain(t *testing.T) {
	f := newChainFixture(t)
	f.event(chOrgA, "login.success")
	f.unifiedEvent(chOrgA, "agent.enrolled", 5*time.Minute)
	target := f.unifiedEvent(chOrgA, "agent.revoked", 4*time.Minute)
	f.unifiedEvent(chOrgA, "agent.report", 3*time.Minute)
	f.unifiedEvent(chOrgA, "agent.report", 0) // inside the grace period
	f.unifiedEvent(chOrgB, "agent.enrolled", 5*time.Minute)
	f.seal()

	v := f.verify(chOrgA)
	require.True(t, v.Intact, v.Break)
	assert.EqualValues(t, 1, v.Sealed, "the audit_events count changed meaning")
	assert.EqualValues(t, 3, v.Unified.Sealed)
	assert.EqualValues(t, 1, v.Unified.Unsealed)

	f.exec(`UPDATE unified_audit_events SET event_type = 'agent.report' WHERE id = $1`, target)
	v = f.verify(chOrgA)
	assert.False(t, v.Intact, "a rewritten device event left the answer at intact")
	assert.Equal(t, target, v.BreakEventID)
	assert.Contains(t, v.Break, "altered")
	assert.True(t, f.verify(chOrgB).Intact, "one organization's break showed in another's answer")

	f.exec(`UPDATE unified_audit_events SET event_type = 'agent.revoked' WHERE id = $1`, target)
	require.True(t, f.verify(chOrgA).Intact, "the restored row still reports a break")

	f.exec(`DELETE FROM unified_audit_events WHERE id = $1`, target)
	v = f.verify(chOrgA)
	assert.False(t, v.Intact, "a deleted device event left the answer at intact")
	assert.Contains(t, v.Break, "missing from the chain")
}

// Every column is either covered by the hash or named here as bookkeeping, so
// a column added later has to be placed in one of the two.
func TestEveryUnifiedColumnIsInTheChain(t *testing.T) {
	f := newChainFixture(t)
	covered := map[string]string{
		"id":         "gen_random_uuid()",
		"org_id":     "", // moves the row to another chain; see below
		"source":     "'openidx'",
		"event_type": "'something.harmless'",
		"route_id":   "NULL",
		"user_id":    "NULL",
		"actor_ip":   "'203.0.113.9'",
		"details":    `'{"agent_id":"agent-2","outcome":"success"}'`,
		"created_at": "NOW() - INTERVAL '99 days'",
	}
	bookkeeping := []string{"chain_seq", "prev_hash", "event_hash", "siem_forwarded_at"}

	var want, got []string
	for c := range covered {
		want = append(want, c)
	}
	want = append(want, bookkeeping...)
	rows, err := f.db.Pool.Query(f.ctx, `SELECT column_name::text FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'unified_audit_events'`)
	require.NoError(t, err)
	got, err = pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	sort.Strings(want)
	sort.Strings(got)
	require.Equal(t, want, got, "a column of unified_audit_events is neither hashed nor listed as bookkeeping")

	f.unifiedEvent(chOrgA, "agent.revoked", 5*time.Minute)
	f.seal()
	for column, value := range covered {
		if value == "" {
			continue
		}
		t.Run(column, func(t *testing.T) {
			tx, err := f.db.Pool.Begin(f.ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(f.ctx) }()
			_, err = tx.Exec(f.ctx, fmt.Sprintf(`UPDATE unified_audit_events SET %s = %s WHERE org_id = $1`, column, value), chOrgA)
			require.NoError(t, err)
			inTx := &ChainSealer{db: tx, logger: f.sealer.logger, log: zap.NewNop()}
			v, err := inTx.VerifyChain(f.ctx, chOrgA)
			require.NoError(t, err)
			assert.False(t, v.Intact, "rewriting %s left the chain verifying", column)
		})
	}
	require.True(t, f.verify(chOrgA).Intact)

	f.exec(`UPDATE unified_audit_events SET siem_forwarded_at = NOW()`)
	assert.True(t, f.verify(chOrgA).Intact, "marking an event as forwarded broke its seal")
	f.exec(`UPDATE unified_audit_events SET org_id = $1`, chOrgB)
	assert.False(t, f.verify(chOrgB).Intact, "an event moved to another organization verified there")
}

// Deleting a user or a route used to null the column on the events that name
// it, which would read as tampering.
func TestDeletingAUserOrRouteLeavesTheEvidenceAlone(t *testing.T) {
	f := newChainFixture(t)
	const gone = "77777777-0000-0000-0000-0000000000c2"
	f.exec(`INSERT INTO users (id, username, email, org_id) VALUES ($1, 'chain-gone', 'chain-gone@test.local', $2)`, gone, chOrgA)
	f.exec(`INSERT INTO proxy_routes (id, name, from_url, to_url, org_id)
	        VALUES ($1, 'chain-r', 'https://app.example.com', 'http://app.example.com:8080', $2)`, chRoute, chOrgA)
	id := f.unifiedEvent(chOrgA, "proxy_access_denied", 5*time.Minute)
	f.exec(`UPDATE unified_audit_events SET user_id = $1 WHERE id = $2`, gone, id)
	f.seal()

	f.exec(`DELETE FROM users WHERE id = $1`, gone)
	f.exec(`DELETE FROM proxy_routes WHERE id = $1`, chRoute)

	v := f.verify(chOrgA)
	assert.True(t, v.Intact, v.Break)
	var user, route string
	require.NoError(t, f.db.Pool.QueryRow(f.ctx,
		`SELECT COALESCE(user_id::text,''), COALESCE(route_id::text,'') FROM unified_audit_events WHERE id = $1`, id).Scan(&user, &route))
	assert.Equal(t, gone, user, "the actor went out of the evidence with the account")
	assert.Equal(t, chRoute, route)
}

// More than one batch is sealed in a single sweep, but a large backlog is left
// for later ones, so it does not keep the other organizations waiting.
func TestASweepCatchesUpWithABacklog(t *testing.T) {
	f := newChainFixture(t)
	const perSweep = chainBatchesPerSweep * chainBatchSize
	const n = perSweep + 7
	f.exec(`INSERT INTO unified_audit_events (org_id, source, event_type, created_at)
	        SELECT $1, 'openidx', 'proxy.decision', NOW() - INTERVAL '1 day' + g * INTERVAL '1 second'
	          FROM generate_series(1, $2::int) g`, chOrgA, n)
	f.unifiedEvent(chOrgB, "agent.revoked", 5*time.Minute)

	f.seal()
	assert.EqualValues(t, perSweep, f.verify(chOrgA).Unified.Sealed)
	assert.EqualValues(t, 1, f.verify(chOrgB).Unified.Sealed, "another organization waited for the backlog")

	f.seal()
	v := f.verify(chOrgA)
	assert.True(t, v.Intact, v.Break)
	assert.EqualValues(t, n, v.Unified.Sealed)
	assert.Zero(t, v.Unified.Unsealed)
}

// The runtime role reads its own organization's events, sealed or not, and no
// other's; it cannot touch the other's chain either.
func TestSealedClientEventsStayInTheirOrganization(t *testing.T) {
	f := newChainFixture(t)
	mine := f.unifiedEvent(chOrgA, "agent.enrolled", 5*time.Minute)
	theirs := f.unifiedEvent(chOrgB, "agent.enrolled", 5*time.Minute)
	f.seal()

	tx, err := f.db.Pool.Begin(f.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, q := range []string{
		`SET LOCAL ROLE openidx_app`,
		`SET LOCAL app.bypass_rls = 'off'`,
		`SET LOCAL app.org_id = '` + chOrgA + `'`,
	} {
		_, err := tx.Exec(f.ctx, q)
		require.NoError(t, err)
	}
	rows, err := tx.Query(f.ctx, `SELECT id::text FROM unified_audit_events WHERE event_hash IS NOT NULL`)
	require.NoError(t, err)
	seen, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	assert.Equal(t, []string{mine}, seen)

	tag, err := tx.Exec(f.ctx, `UPDATE unified_audit_events SET siem_forwarded_at = NOW() WHERE id = $1`, theirs)
	require.NoError(t, err)
	assert.Zero(t, tag.RowsAffected())
}

// The endpoint answers for the caller's organization and says both things: the
// one verdict, and which trail it came from.
func TestTheVerifyEndpointCoversClientEvents(t *testing.T) {
	f := newChainFixture(t)
	f.unifiedEvent(chOrgA, "agent.enrolled", 5*time.Minute)
	broken := f.unifiedEvent(chOrgB, "agent.revoked", 5*time.Minute)
	f.seal()
	f.exec(`UPDATE unified_audit_events SET details = '{}' WHERE id = $1`, broken)

	svc := &Service{db: f.db, logger: zap.NewNop(), sealer: f.sealer}
	ask := func(org string) map[string]any {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/audit/chain/verify", nil).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: org}))
		svc.handleVerifyChain(c)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var out map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
		return out
	}

	a := ask(chOrgA)
	assert.Equal(t, true, a["intact"], a)
	assert.EqualValues(t, 1, a["unified_events"].(map[string]any)["sealed_events"])
	b := ask(chOrgB)
	assert.Equal(t, false, b["intact"], b)
	assert.Equal(t, broken, b["break_event_id"])
	assert.True(t, strings.HasPrefix(b["break"].(string), "unified_audit_events: "), b["break"])
}

// recordingSink counts what reaches the SIEM, by event id.
type recordingSink struct {
	mu   sync.Mutex
	fail bool
	hold func() // runs while a delivery is in flight
	got  map[string]int
	last map[string]siemEvent
}

func (r *recordingSink) deliver(events []siemEvent) error {
	if r.hold != nil {
		r.hold()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return errors.New("collector unavailable")
	}
	if r.got == nil {
		r.got, r.last = map[string]int{}, map[string]siemEvent{}
	}
	for _, e := range events {
		r.got[e.ID]++
		r.last[e.ID] = e
	}
	return nil
}
func (r *recordingSink) Close() error { return nil }

func TestClientEventsReachTheSIEMOnce(t *testing.T) {
	f := newChainFixture(t)
	sink := &recordingSink{fail: true}
	fwd := func() *siemForwarder {
		return &siemForwarder{svc: &Service{db: f.db, logger: zap.NewNop()}, cfg: SIEMConfig{BatchSize: 3},
			logger: zap.NewNop(), sink: sink}
	}

	first := f.unifiedEvent(chOrgA, "agent.revoked", 5*time.Minute)
	other := f.unifiedEvent(chOrgB, "agent.enrolled", 4*time.Minute)
	login := f.event(chOrgA, "login.success")
	require.Error(t, fwd().forwardBatch(f.ctx), "a refused delivery was not reported")
	require.Error(t, f.db.WithTx(f.ctx, func(tx pgx.Tx) error { return fwd().forwardUnifiedBatch(f.ctx, tx) }))
	sink.fail = false

	drain := func(replicas int) {
		var wg sync.WaitGroup
		for i := 0; i < replicas; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := 0; j < 10; j++ {
					if err := fwd().forwardBatch(f.ctx); err != nil {
						t.Errorf("forward: %v", err)
					}
				}
			}()
		}
		wg.Wait()
	}
	drain(1)

	// The imports write events that happened before ones already sent.
	late := f.unifiedEvent(chOrgA, "connection.start", time.Hour)
	var burst []string
	for i := 0; i < 8; i++ {
		burst = append(burst, f.unifiedEvent(chOrgA, "agent.report", time.Minute))
	}
	drain(4)

	// A second replica polls while the first is still waiting for the SIEM.
	during := f.unifiedEvent(chOrgA, "agent.quarantined", time.Minute)
	rival := &recordingSink{}
	slow := fwd()
	slow.sink = &recordingSink{hold: func() {
		second := fwd()
		second.sink = rival
		if err := second.forwardBatch(f.ctx); err != nil {
			t.Errorf("second replica: %v", err)
		}
	}}
	require.NoError(t, slow.forwardBatch(f.ctx))
	assert.Equal(t, 1, slow.sink.(*recordingSink).got[during])
	assert.Empty(t, rival.got, "two replicas delivered the same event")

	for _, id := range append([]string{first, other, login, late}, burst...) {
		assert.Equal(t, 1, sink.got[id], "event %s was delivered %d times, want once", id, sink.got[id])
	}

	e := sink.last[first]
	assert.Equal(t, "agent.revoked", e.EventType)
	assert.Equal(t, "agent.revoked", e.Action)
	assert.Equal(t, "access-service", e.Category)
	assert.Equal(t, "success", e.Outcome)
	assert.Equal(t, chOrgA, e.OrgID)
	assert.Equal(t, chUser, e.ActorID)
	assert.Equal(t, chRoute, e.TargetID)
	assert.JSONEq(t, `{"agent_id":"agent-1","outcome":"success"}`, string(e.Details))
}

// An access-service write neither waits for a collector that does not answer
// nor for a sealing pass: a revoke records its event at once.
func TestRecordingAnEventDoesNotWaitForSealerOrSIEM(t *testing.T) {
	f := newChainFixture(t)
	f.unifiedEvent(chOrgA, "agent.enrolled", 5*time.Minute)
	tx, err := f.db.Pool.Begin(f.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	// What a forwarder mid-delivery and a sealer mid-batch hold.
	for _, q := range []string{
		`SELECT id FROM unified_audit_events FOR UPDATE`,
		`SELECT id FROM siem_forward_cursor FOR UPDATE`,
		`SELECT pg_advisory_xact_lock(hashtext('` + unifiedTrail.lock + chOrgA + `'))`,
		`UPDATE unified_audit_events SET chain_seq = 1, prev_hash = '', event_hash = 'x'`,
	} {
		_, err := tx.Exec(f.ctx, q)
		require.NoError(t, err)
	}
	ctx, cancel := context.WithTimeout(f.ctx, 5*time.Second)
	defer cancel()
	_, err = f.db.Pool.Exec(ctx, `INSERT INTO unified_audit_events (org_id, source, event_type, user_id)
		VALUES ($1, 'access-service', 'agent.revoked', $2)`, chOrgA, chUser)
	require.NoError(t, err, "recording a revoke waited for the sealer or the forwarder")
}
