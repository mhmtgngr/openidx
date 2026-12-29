package audit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
)

// The rows of a chain vouch for each other, but nothing after the last one
// vouches for that. The head does: how far a chain has been sealed, signed with
// the chain key. The sealer moves it in the transaction that seals the rows,
// verification requires the row it names, and the forwarder sends it to the
// SIEM, where the database's own users cannot reach it.

// ChainHead is the newest sealed position of one organization's chain.
type ChainHead struct {
	Sequence int64     `json:"sequence"`
	Hash     string    `json:"hash"`
	SealedAt time.Time `json:"sealed_at"`

	trail     string
	signature string
}

// sign computes the head's signature. The leading word keeps it from standing
// in for a row's hash, which is made with the same key.
func (h *ChainHead) sign(secret, orgID string) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(strings.Join([]string{"audit_chain_head", h.trail, orgID,
		strconv.FormatInt(h.Sequence, 10), h.Hash, h.SealedAt.UTC().Format(chainHeadTime)}, "\x00")))
	return hex.EncodeToString(m.Sum(nil))
}

// chainHeadTime has milliseconds, the most every SIEM format carries.
const chainHeadTime = "2006-01-02T15:04:05.000Z"

func (h *ChainHead) signedBy(secret, orgID string) bool {
	return hmac.Equal([]byte(h.signature), []byte(h.sign(secret, orgID)))
}

// ParseChainHead reads a head as the SIEM received it: "<table>:<sequence>:<hash>".
func ParseChainHead(s string) (ChainHead, error) {
	table, rest, _ := strings.Cut(s, ":")
	num, hash, _ := strings.Cut(rest, ":")
	seq, err := strconv.ParseInt(num, 10, 64)
	if err != nil || seq < 1 || hash == "" || (table != eventTrail.table && table != unifiedTrail.table) {
		return ChainHead{}, errors.New("a chain head is written <table>:<sequence>:<hash>")
	}
	return ChainHead{trail: table, Sequence: seq, Hash: hash}, nil
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// readChainHead returns the recorded head, or nil when there is none yet.
func readChainHead(ctx context.Context, db rowQuerier, t chainTrail, orgID string) (*ChainHead, error) {
	h := &ChainHead{trail: t.table}
	err := db.QueryRow(ctx,
		`SELECT chain_seq, event_hash, sealed_at, signature FROM audit_chain_heads
		  WHERE org_id = $1 AND trail = $2`, orgID, t.table).
		Scan(&h.Sequence, &h.Hash, &h.SealedAt, &h.signature)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the chain head: %w", err)
	}
	return h, nil
}

// chainStart decides where sealing goes on, given the newest sealed row. That
// is after the head when rows up to it are gone, so the gap stays in the
// sequence instead of being filled by new rows. moveHead is false when the head
// and the rows disagree: the head then stays as the evidence of that.
func (s *ChainSealer) chainStart(ctx context.Context, tx pgx.Tx, t chainTrail, orgID string, seq int64, hash string) (_ int64, _ string, head *ChainHead, moveHead bool, _ error) {
	head, err := readChainHead(ctx, tx, t, orgID)
	if err != nil || head == nil {
		return seq, hash, nil, err == nil, err
	}
	problem := ""
	switch {
	case !head.signedBy(s.logger.secret, orgID):
		problem = "the recorded chain head does not carry a valid signature"
	case seq < head.Sequence:
		s.log.Error("sealed audit events are missing; sealing goes on after the recorded chain head",
			zap.String("org_id", orgID), zap.String("table", t.table),
			zap.Int64("last_event", seq), zap.Int64("head", head.Sequence))
		return head.Sequence, head.Hash, head, true, nil
	default:
		// Rows past the head come from a replica that does not record one yet.
		var at string
		err := tx.QueryRow(ctx, `SELECT event_hash FROM `+t.table+` WHERE org_id = $1 AND chain_seq = $2`,
			orgID, head.Sequence).Scan(&at)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return 0, "", nil, false, fmt.Errorf("read the event at the chain head: %w", err)
		}
		if at != head.Hash {
			problem = "the chain does not hold the event the recorded head names"
		}
	}
	if problem != "" {
		s.log.Error("audit chain head not advanced", zap.String("problem", problem),
			zap.String("org_id", orgID), zap.String("table", t.table), zap.Int64("head", head.Sequence))
	}
	return seq, hash, head, problem == "", nil
}

func (s *ChainSealer) recordChainHead(ctx context.Context, tx pgx.Tx, t chainTrail, orgID string, seq int64, hash string) error {
	h := ChainHead{trail: t.table, Sequence: seq, Hash: hash, SealedAt: time.Now().UTC().Truncate(time.Millisecond)}
	if _, err := tx.Exec(ctx,
		`INSERT INTO audit_chain_heads (org_id, trail, chain_seq, event_hash, sealed_at, signature)
		 VALUES ($1, $2, $3, $4, $5, $6)
		 ON CONFLICT (org_id, trail) DO UPDATE
		    SET chain_seq = EXCLUDED.chain_seq, event_hash = EXCLUDED.event_hash,
		        sealed_at = EXCLUDED.sealed_at, signature = EXCLUDED.signature`,
		orgID, t.table, seq, hash, h.SealedAt, h.sign(s.logger.secret, orgID)); err != nil {
		return fmt.Errorf("record the chain head: %w", err)
	}
	return nil
}

// chainHeadEvery is the shortest time between two heads of one chain sent to
// the SIEM. A busy chain moves its head every sweep, and SIEMs bill by volume.
const chainHeadEvery = 5 * time.Minute

// forwardChainHeads ships the heads that have moved since they were last sent.
func (f *siemForwarder) forwardChainHeads(ctx context.Context, tx pgx.Tx) error {
	if held, err := f.claimCursor(ctx, tx); err != nil || !held {
		return err
	}
	rows, err := tx.Query(ctx,
		//orgscope:ignore install-wide SIEM feed under bypass-RLS; each record names its organization
		`SELECT org_id::text, trail, chain_seq, event_hash, sealed_at, signature
		   FROM audit_chain_heads
		  WHERE chain_seq > siem_seq AND (siem_sent_at IS NULL OR siem_sent_at < $1)
		  ORDER BY siem_sent_at NULLS FIRST, org_id, trail
		  LIMIT $2`, time.Now().Add(-chainHeadEvery), f.cfg.BatchSize)
	if err != nil {
		return fmt.Errorf("query chain heads: %w", err)
	}
	defer rows.Close()
	var batch []siemEvent
	var orgs, trails []string
	var seqs []int64
	for rows.Next() {
		var org string
		var h ChainHead
		if err := rows.Scan(&org, &h.trail, &h.Sequence, &h.Hash, &h.SealedAt, &h.signature); err != nil {
			return fmt.Errorf("scan chain head: %w", err)
		}
		// Only fields that all three formats carry, so the record can be checked
		// whichever one is in use.
		batch = append(batch, siemEvent{
			ID: h.signature, Timestamp: h.SealedAt, OrgID: org,
			EventType: "audit.chain_head", Category: "audit", Action: "audit.chain_head", Outcome: "success",
			Target: h.trail, TargetID: fmt.Sprintf("%s:%d:%s", h.trail, h.Sequence, h.Hash),
		})
		orgs, trails, seqs = append(orgs, org), append(trails, h.trail), append(seqs, h.Sequence)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read chain heads: %w", err)
	}
	if len(batch) == 0 {
		return nil
	}
	if err := f.deliver(batch); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		//orgscope:ignore install-wide SIEM delivery mark on the heads just sent
		`UPDATE audit_chain_heads h SET siem_seq = s.seq, siem_sent_at = NOW()
		   FROM unnest($1::uuid[], $2::text[], $3::bigint[]) AS s(org_id, trail, seq)
		  WHERE h.org_id = s.org_id AND h.trail = s.trail`, orgs, trails, seqs); err != nil {
		return fmt.Errorf("mark chain heads as forwarded: %w", err)
	}
	return nil
}
