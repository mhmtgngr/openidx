package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

func (f *chainFixture) forwarder(sink siemSink, batch int) *siemForwarder {
	return &siemForwarder{svc: &Service{db: f.db, logger: zap.NewNop()}, cfg: SIEMConfig{BatchSize: batch},
		logger: zap.NewNop(), sink: sink}
}

// headIn returns the last chain-head record the sink got for one trail of org A.
func headIn(sink *recordingSink, trail string) (siemEvent, bool) {
	var out siemEvent
	for _, e := range sink.last {
		if e.EventType == "audit.chain_head" && e.OrgID == chOrgA && e.Target == trail && !e.Timestamp.Before(out.Timestamp) {
			out = e
		}
	}
	return out, out.ID != ""
}

// Taking away the newest sealed rows leaves a shorter chain in which every
// remaining link holds. Each case is run on both trails.
func TestTheEndOfTheChainIsCovered(t *testing.T) {
	for _, trail := range chainTrails {
		for name, change := range map[string]string{
			"deleted": `DELETE FROM %s WHERE org_id = $1 AND chain_seq >= 2`,
			"unsealed and edited": `UPDATE %s SET actor_ip = '203.0.113.9', chain_seq = NULL, prev_hash = NULL, event_hash = NULL
			                         WHERE org_id = $1 AND chain_seq >= 2`,
			"all deleted": `DELETE FROM %s WHERE org_id = $1`,
		} {
			t.Run(trail.table+" "+name, func(t *testing.T) {
				f := newChainFixture(t)
				write := func() {
					if trail == eventTrail {
						f.event(chOrgA, "role.granted")
					} else {
						f.unifiedEvent(chOrgA, "agent.revoked", 5*time.Minute)
					}
				}
				for i := 0; i < 3; i++ {
					write()
				}
				f.seal()
				require.True(t, f.verify(chOrgA).Intact)

				f.exec(fmt.Sprintf(change, trail.table), chOrgA)
				v := f.verify(chOrgA)
				assert.False(t, v.Intact, "the end of the chain is gone and the answer is still intact")
				assert.Contains(t, v.Break, "missing from the chain")

				// Sealing goes on, and must not fill the hole with other events.
				for i := 0; i < 4; i++ {
					write()
				}
				f.seal()
				v = f.verify(chOrgA)
				assert.False(t, v.Intact, "sealing newer events covered the missing ones up")
				assert.Contains(t, v.Break, "missing from the chain")
			})
		}
	}
}

func TestTheRecordedHeadOnlyMovesForward(t *testing.T) {
	f := newChainFixture(t)
	f.event(chOrgA, "a")
	f.event(chOrgA, "b")
	f.seal()
	asApp := func(q string, args ...any) error {
		tx, err := f.db.Pool.Begin(f.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(f.ctx) }()
		for _, s := range []string{`SET LOCAL ROLE openidx_app`, `SET LOCAL app.org_id = '` + chOrgA + `'`} {
			_, err := tx.Exec(f.ctx, s)
			require.NoError(t, err)
		}
		tag, err := tx.Exec(f.ctx, q, args...)
		if err == nil {
			require.EqualValues(t, 1, tag.RowsAffected(), "the statement matched nothing; this test proves nothing")
		}
		return err
	}
	assert.ErrorContains(t, asApp(`DELETE FROM audit_chain_heads WHERE trail = 'audit_events'`), "cannot be deleted")
	// The trigger must look the organization up in the real table, whatever the
	// session has put in front of it.
	func() {
		conn, err := f.db.Pool.Raw().Acquire(f.ctx)
		require.NoError(t, err)
		defer conn.Release()
		tx, err := conn.Begin(f.ctx)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback(f.ctx) }()
		for _, s := range []string{`SET LOCAL ROLE openidx_app`, `SET LOCAL app.org_id = '` + chOrgA + `'`,
			`CREATE TEMP TABLE organizations (id UUID) ON COMMIT DROP`} {
			_, err := tx.Exec(f.ctx, s)
			require.NoError(t, err)
		}
		_, err = tx.Exec(f.ctx, `DELETE FROM audit_chain_heads`)
		assert.ErrorContains(t, err, "cannot be deleted")
	}()
	assert.ErrorContains(t, asApp(`UPDATE audit_chain_heads SET chain_seq = 1`), "only moves forward")
	assert.ErrorContains(t, asApp(`UPDATE audit_chain_heads SET event_hash = 'x'`), "only moves forward")
	assert.ErrorContains(t, asApp(`UPDATE audit_chain_heads SET trail = 'unified_audit_events'`), "only moves forward")
	assert.NoError(t, asApp(`UPDATE audit_chain_heads SET siem_sent_at = NOW()`))

	// Forward is allowed, but not without the key; and the sealer does not
	// replace the evidence.
	f.exec(`UPDATE audit_chain_heads SET chain_seq = 9 WHERE org_id = $1`, chOrgA)
	for i := 0; i < 2; i++ {
		v := f.verify(chOrgA)
		assert.False(t, v.Intact)
		assert.Contains(t, v.Break, "signature")
		f.event(chOrgA, "c")
		f.seal()
	}

	// The head goes with its organization.
	const gone = "00000000-0000-0000-0000-0000000000c1"
	f.exec(`INSERT INTO organizations (id, name, slug) VALUES ($1, 'chain-gone', 'chain-gone')`, gone)
	f.unifiedEvent(gone, "agent.enrolled", 5*time.Minute)
	f.seal()
	f.exec(`DELETE FROM organizations WHERE id = $1`, gone)
	var n int
	require.NoError(t, f.db.Pool.QueryRow(f.ctx, `SELECT COUNT(*) FROM audit_chain_heads WHERE org_id = $1`, gone).Scan(&n))
	assert.Zero(t, n)
}

// A chain sealed by a release without heads gets one, and a replica of that
// release may go on sealing past the head during a rolling update.
func TestAHeadCatchesUpWithRowsSealedWithoutOne(t *testing.T) {
	f := newChainFixture(t)
	f.event(chOrgA, "a")
	f.event(chOrgA, "b")
	f.seal()
	old, err := f.db.Pool.Begin(f.ctx)
	require.NoError(t, err)
	_, err = old.Exec(f.ctx, `ALTER TABLE audit_chain_heads DISABLE TRIGGER USER`)
	require.NoError(t, err)
	_, err = old.Exec(f.ctx, `DELETE FROM audit_chain_heads`)
	require.NoError(t, err)
	_, err = old.Exec(f.ctx, `ALTER TABLE audit_chain_heads ENABLE TRIGGER USER`)
	require.NoError(t, err)
	require.NoError(t, old.Commit(f.ctx))

	v := f.verify(chOrgA)
	assert.True(t, v.Intact, "a chain from before the upgrade reads as broken: %s", v.Break)
	assert.Nil(t, v.Head)
	f.seal() // nothing new to seal
	v = f.verify(chOrgA)
	require.NotNil(t, v.Head, "a quiet organization's chain got no head")
	assert.EqualValues(t, 2, v.Head.Sequence)

	// The older replica: it seals from the last row and records nothing.
	id := f.event(chOrgA, "c")
	var prev string
	require.NoError(t, f.db.Pool.QueryRow(f.ctx, `SELECT event_hash FROM audit_events WHERE org_id = $1 AND chain_seq = 2`, chOrgA).Scan(&prev))
	rows, err := f.db.Pool.Query(f.ctx, `SELECT `+chainColumns+` FROM audit_events WHERE id = $1`, id)
	require.NoError(t, err)
	require.True(t, rows.Next())
	e, err := scanChainRow(rows)
	require.NoError(t, err)
	rows.Close()
	require.NoError(t, f.sealer.logger.PrepareForStorage(e, prev))
	f.exec(`UPDATE audit_events SET chain_seq = 3, prev_hash = $1, event_hash = $2 WHERE id = $3`, e.PreviousHash, e.Hash, id)
	require.True(t, f.verify(chOrgA).Intact)

	f.event(chOrgA, "d")
	f.seal()
	v = f.verify(chOrgA)
	assert.True(t, v.Intact, v.Break)
	assert.EqualValues(t, 4, v.Head.Sequence)
}

// What the SIEM holds still convicts when the database agrees with itself.
func TestAHeadFromTheSIEMIsCheckedAgainstTheChain(t *testing.T) {
	f := newChainFixture(t)
	for i := 0; i < 3; i++ {
		f.event(chOrgA, "role.granted")
	}
	f.seal()
	sink := &recordingSink{}
	require.NoError(t, f.forwarder(sink, 100).forwardBatch(f.ctx))
	rec, ok := headIn(sink, "audit_events")
	require.True(t, ok, "no chain head reached the SIEM")
	assert.True(t, strings.HasPrefix(rec.TargetID, "audit_events:3:"), rec.TargetID)

	// The record can be checked from what it carries, with the key alone.
	h, err := ParseChainHead(rec.TargetID)
	require.NoError(t, err)
	h.SealedAt, h.signature = rec.Timestamp, rec.ID
	assert.True(t, h.signedBy("chain-test-secret", chOrgA))
	assert.False(t, h.signedBy("chain-test-secret", chOrgB))
	assert.False(t, h.signedBy("another-secret", chOrgA))

	svc := &Service{db: f.db, logger: zap.NewNop(), sealer: f.sealer}
	ask := func(head string) (int, map[string]any) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/audit/chain/verify?head="+url.QueryEscape(head), nil).
			WithContext(orgctx.With(context.Background(), orgctx.Org{ID: chOrgA}))
		svc.handleVerifyChain(c)
		var out map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
		return w.Code, out
	}
	code, out := ask(rec.TargetID)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, true, out["intact"], out)
	assert.EqualValues(t, 3, out["head"].(map[string]any)["sequence"])
	for _, bad := range []string{"", "3:abc", "users:3:abc", "audit_events:0:abc", "audit_events:3:"} {
		code, _ := ask(bad)
		assert.Equal(t, http.StatusBadRequest, code, "head %q", bad)
	}

	// The whole chain replaced by a consistent one.
	for _, q := range []string{
		`ALTER TABLE audit_chain_heads DISABLE TRIGGER USER`,
		`DELETE FROM audit_chain_heads`,
		`ALTER TABLE audit_chain_heads ENABLE TRIGGER USER`,
		`DELETE FROM audit_events WHERE chain_seq = 3`,
	} {
		f.exec(q)
	}
	f.seal()
	require.True(t, f.verify(chOrgA).Intact, "the database is not consistent, so the next check proves nothing")
	_, out = ask(rec.TargetID)
	assert.Equal(t, false, out["intact"], "the SIEM's head names an event that is gone")
	f.event(chOrgA, "login.success")
	f.event(chOrgA, "login.success")
	f.seal()
	_, out = ask(rec.TargetID)
	assert.Equal(t, false, out["intact"], "another event took the place of the one the SIEM's head names")
}

func TestChainHeadsGoToTheSIEMWhenTheyMove(t *testing.T) {
	f := newChainFixture(t)
	f.event(chOrgA, "a")
	f.unifiedEvent(chOrgA, "agent.enrolled", 5*time.Minute)
	f.seal()
	sink := &recordingSink{fail: true}
	step := func() error {
		fwd := f.forwarder(sink, 100)
		return f.db.WithTx(f.ctx, func(tx pgx.Tx) error { return fwd.forwardChainHeads(f.ctx, tx) })
	}
	require.Error(t, step())
	sink.fail = false
	require.NoError(t, step())
	_, a := headIn(sink, "audit_events")
	_, u := headIn(sink, "unified_audit_events")
	assert.True(t, a && u, "a head refused once was not sent again")

	sent := len(sink.got)
	f.event(chOrgA, "b")
	f.seal()
	require.NoError(t, step())
	assert.Len(t, sink.got, sent, "a second head went out right after the first")
	f.exec(`UPDATE audit_chain_heads SET siem_sent_at = NOW() - INTERVAL '1 hour'`)
	require.NoError(t, step())
	require.NoError(t, step())
	assert.Len(t, sink.got, sent+1)
	rec, _ := headIn(sink, "audit_events")
	assert.Contains(t, rec.TargetID, "audit_events:2:")
	for id, n := range sink.got {
		assert.Equal(t, 1, n, id)
	}
}

// An event whose transaction commits after a later one was sent still goes out.
func TestAnEventThatCommitsLateReachesTheSIEM(t *testing.T) {
	f := newChainFixture(t)
	sink := &recordingSink{}
	fwd := f.forwarder(sink, 100)
	tx, err := f.db.Pool.Begin(f.ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(f.ctx) }()
	insert := `INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome, org_id)
	           VALUES (gen_random_uuid(), NOW() - $1::int * INTERVAL '1 second', 'authentication', 'security', 'late', 'success', $2)
	           RETURNING id::text`
	var late, prompt string
	require.NoError(t, tx.QueryRow(f.ctx, insert, 20, chOrgA).Scan(&late))
	require.NoError(t, f.db.Pool.QueryRow(f.ctx, insert, 10, chOrgA).Scan(&prompt))
	require.NoError(t, fwd.forwardBatch(f.ctx))
	require.Equal(t, 1, sink.got[prompt])
	require.NoError(t, tx.Commit(f.ctx))

	for i := 0; i < 3; i++ {
		require.NoError(t, fwd.forwardBatch(f.ctx))
	}
	assert.Equal(t, 1, sink.got[late], "the event that committed late")
	assert.Equal(t, 1, sink.got[prompt])
}

// During a rolling update the older release reads and moves the cursor, and
// knows nothing of the marks. It takes nothing this one has sent, both do not
// send at once, and nothing is lost.
func TestTheForwarderSharesTheFeedWithTheReleaseBefore(t *testing.T) {
	f := newChainFixture(t)
	f.exec(`UPDATE audit_events SET siem_forwarded_at = NOW()`)
	first := f.event(chOrgA, "one")
	sink := &recordingSink{}
	fwd := f.forwarder(sink, 100)
	require.NoError(t, fwd.forwardBatch(f.ctx))
	require.Equal(t, 1, sink.got[first])

	pastCursor := func(q interface {
		Query(context.Context, string, ...any) (pgx.Rows, error)
	}) []string {
		rows, err := q.Query(f.ctx, `SELECT e.id::text FROM audit_events e, siem_forward_cursor c
			WHERE (e.timestamp, e.id) > (c.last_ts, COALESCE(c.last_id, '00000000-0000-0000-0000-000000000000'))`)
		require.NoError(t, err)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		return ids
	}
	assert.Empty(t, pastCursor(f.db.Pool), "the older release would send this one's events again")

	// The older release mid-delivery: it holds the cursor row.
	var second string
	require.NoError(t, f.db.Pool.QueryRow(f.ctx, `INSERT INTO audit_events (id, timestamp, event_type, category, action, outcome, org_id)
		VALUES (gen_random_uuid(), NOW(), 'authentication', 'security', 'two', 'success', $1) RETURNING id::text`, chOrgA).Scan(&second))
	old, err := f.db.Pool.Begin(f.ctx)
	require.NoError(t, err)
	defer func() { _ = old.Rollback(f.ctx) }()
	_, err = old.Exec(f.ctx, `SELECT 1 FROM siem_forward_cursor WHERE id = 1 FOR UPDATE SKIP LOCKED`)
	require.NoError(t, err)
	assert.Equal(t, []string{second}, pastCursor(old))
	require.NoError(t, fwd.forwardBatch(f.ctx))
	assert.Zero(t, sink.got[second], "both releases sent the event at the same time")
	require.NoError(t, old.Rollback(f.ctx))
	require.NoError(t, fwd.forwardBatch(f.ctx))
	assert.Equal(t, 1, sink.got[second])

	// An event from the past must not pull the cursor back.
	f.event(chOrgA, "older")
	require.NoError(t, fwd.forwardBatch(f.ctx))
	assert.Empty(t, pastCursor(f.db.Pool), "the cursor went backwards")
}
