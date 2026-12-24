package access

// The cut is signalled to every replica, and the replica that cuts says what it
// could not reach.
//
// Each replica subscribes to revocation.CutChannel and keeps itself in a list
// of replicas. A signal only makes a replica judge the named user's or
// session's connections again (live_connections.go); nothing is closed because
// a message said so. Without the signal the same connections close at their
// next recheck.
//
// The kill switch asks for an answer: each listed replica pushes what it closed,
// and one that does not answer in time is named in the result, with the routes
// whose data path no replica holds.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/revocation"
)

const (
	// liveReplicasKey is the list of replicas, each scored by the Redis
	// server's time of its last heartbeat.
	liveReplicasKey  = "openidx:access:replicas"
	liveAckKeyPrefix = "openidx:access:cut_ack:"

	liveHeartbeatEvery = 5 * time.Second
	liveReplicaStale   = 15 * time.Second
	liveAckWait        = 2 * time.Second
	liveAckPoll        = 50 * time.Millisecond
	liveAckTTL         = 30 * time.Second
	// liveCutRemembered is how long an ended connection still counts in an answer.
	liveCutRemembered = time.Minute
)

// liveCut is a connection that was cut and has ended.
type liveCut struct {
	userID string
	at     time.Time
}

type liveCutAck struct {
	Replica string `json:"replica"`
	Closed  int    `json:"closed"`
}

// noteCut records an ended connection that was cut. r.mu is held.
func (r *liveRegistry) noteCut(lc *liveConn) {
	lc.mu.Lock()
	reason, at := lc.reason, lc.cutAt
	lc.mu.Unlock()
	if reason == "" {
		return
	}
	old := 0
	for old < len(r.cuts) && time.Since(r.cuts[old].at) > liveCutRemembered {
		old++
	}
	r.cuts = append(r.cuts[old:], liveCut{userID: lc.userID, at: at})
}

// closedSince counts the user's connections cut at or after since.
func (r *liveRegistry) closedSince(userID string, since time.Time) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.cuts {
		if c.userID == userID && !c.at.Before(since) {
			n++
		}
	}
	for lc := range r.conns {
		lc.mu.Lock()
		if lc.userID == userID && lc.reason != "" && !lc.cutAt.Before(since) {
			n++
		}
		lc.mu.Unlock()
	}
	return n
}

func (r *liveRegistry) replicaID() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.id == "" {
		r.id = uuid.NewString()
	}
	return r.id
}

// recheckNow judges the matching connections at once, beside their own clock,
// and returns when each has been judged.
func (s *Service) recheckNow(userID, sessionID string) {
	var matching []*liveConn
	s.live.mu.Lock()
	for lc := range s.live.conns {
		if (userID != "" && lc.userID == userID) || (sessionID != "" && (lc.sessionID == sessionID || lc.loginSessionID == sessionID)) {
			matching = append(matching, lc)
		}
	}
	s.live.mu.Unlock()
	var wg sync.WaitGroup
	for _, lc := range matching {
		wg.Add(1)
		go func(lc *liveConn) {
			defer wg.Done()
			if reason := s.judgeWithin(lc); reason != "" {
				lc.cut(reason)
			}
		}(lc)
	}
	wg.Wait()
}

func (s *Service) cutRedis() *goredis.Client {
	if s.redis == nil {
		return nil
	}
	return s.redis.RevocationDB()
}

// StartLiveCutSubscriber listens for the cut signal and keeps this replica in
// the list of replicas until ctx ends.
func (s *Service) StartLiveCutSubscriber(ctx context.Context) {
	client := s.cutRedis()
	if client == nil {
		return
	}
	// The client resubscribes by itself after a lost connection.
	sub := client.Subscribe(ctx, revocation.CutChannel)
	if _, err := sub.Receive(ctx); err != nil {
		s.logger.Error("the cut signal is not subscribed yet; open connections close at their own recheck", zap.Error(err))
	}
	s.announceReplica(ctx)
	messages := sub.Channel()
	beat := time.NewTicker(liveHeartbeatEvery)
	go func() {
		defer beat.Stop()
		defer func() { _ = sub.Close() }()
		for {
			select {
			case <-ctx.Done():
				leave, cancel := context.WithTimeout(context.WithoutCancel(ctx), liveCheckBudget)
				defer cancel()
				if err := client.ZRem(leave, liveReplicasKey, s.live.replicaID()).Err(); err != nil {
					s.logger.Debug("this replica could not leave the replica list", zap.Error(err))
				}
				return
			case <-beat.C:
				s.announceReplica(ctx)
			case m, ok := <-messages:
				if !ok {
					return
				}
				received := time.Now()
				go s.heardCut(context.WithoutCancel(ctx), m.Payload, received)
			}
		}
	}()
}

// announceReplica puts this replica in the list and drops the ones that have
// gone quiet. The Redis server's clock scores both, so replicas whose clocks
// differ do not drop each other.
func (s *Service) announceReplica(ctx context.Context) {
	client := s.cutRedis()
	now, err := client.Time(ctx).Result()
	if err == nil {
		err = client.ZAdd(ctx, liveReplicasKey, goredis.Z{Score: float64(now.UnixMilli()), Member: s.live.replicaID()}).Err()
	}
	if err == nil {
		err = client.ZRemRangeByScore(ctx, liveReplicasKey, "-inf",
			"("+strconv.FormatInt(now.Add(-liveReplicaStale).UnixMilli(), 10)).Err()
	}
	if err != nil {
		s.logger.Warn("this replica could not announce itself for the cut signal", zap.Error(err))
	}
}

// heardCut judges what a signal names and, when asked, answers with what this
// replica closed for it.
func (s *Service) heardCut(ctx context.Context, payload string, received time.Time) {
	sig, err := revocation.ParseCutSignal(payload)
	if err != nil {
		s.logger.Warn("an unreadable cut signal was ignored", zap.Error(err))
		return
	}
	s.recheckNow(sig.UserID, sig.SessionID)
	self := s.live.replicaID()
	if sig.Ack == "" || sig.From == self {
		return
	}
	since := received.Add(-time.Duration(sig.AgeMillis) * time.Millisecond)
	answer, err := json.Marshal(liveCutAck{Replica: self, Closed: s.live.closedSince(sig.UserID, since)})
	if err == nil {
		key := liveAckKeyPrefix + sig.Ack
		pipe := s.cutRedis().Pipeline()
		pipe.RPush(ctx, key, answer)
		pipe.Expire(ctx, key, liveAckTTL)
		_, err = pipe.Exec(ctx)
	}
	if err != nil {
		s.logger.Warn("the cut was applied here but could not be acknowledged", zap.Error(err))
	}
}

// signalSessionCut has every replica look again at one session's connections.
func (s *Service) signalSessionCut(ctx context.Context, sessionID string) {
	go s.recheckNow("", sessionID)
	client := s.cutRedis()
	if client == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), liveCheckBudget)
	defer cancel()
	if err := revocation.PublishCut(ctx, client, revocation.CutSignal{SessionID: sessionID}); err != nil {
		s.logger.Warn("the end of a session was not signalled; other replicas close it at their own recheck",
			logsafe.String("session_id", sessionID), zap.Error(err))
	}
}

// liveCutPress is one cut under way: what was asked, and of whom.
type liveCutPress struct {
	userID   string
	started  time.Time
	ack      string
	replicas []string // the other replicas that were in the list
	deadline time.Time
	err      error // the other replicas could not be listed or signalled
}

// signalLiveCut closes the user's connections on this replica and asks the
// others to close theirs. started is when the cut began.
func (s *Service) signalLiveCut(ctx context.Context, userID string, started time.Time) *liveCutPress {
	press := &liveCutPress{userID: userID, started: started, ack: uuid.NewString()}
	ctx = context.WithoutCancel(ctx)
	if client := s.cutRedis(); client == nil {
		press.err = errors.New("no redis client")
	} else {
		self := s.live.replicaID()
		now, err := client.Time(ctx).Result()
		if err == nil {
			var listed []string
			listed, err = client.ZRangeArgs(ctx, goredis.ZRangeArgs{
				Key: liveReplicasKey, ByScore: true,
				Start: strconv.FormatInt(now.Add(-liveReplicaStale).UnixMilli(), 10), Stop: "+inf",
			}).Result()
			for _, id := range listed {
				if id != self {
					press.replicas = append(press.replicas, id)
				}
			}
		}
		// Signalled even when the list could not be read.
		if perr := revocation.PublishCut(ctx, client, revocation.CutSignal{
			UserID: userID, Ack: press.ack, From: self, AgeMillis: time.Since(started).Milliseconds(),
		}); perr != nil {
			err = perr
		}
		press.err = err
	}
	press.deadline = time.Now().Add(liveAckWait)
	s.recheckNow(userID, "")
	return press
}

// reportLiveCut writes into res what was closed and what was out of reach.
// proxyRouteIDs are the routes of the application sessions the press ended.
func (s *Service) reportLiveCut(ctx context.Context, press *liveCutPress, res *KillSwitchResult,
	proxyRouteIDs []string, warn func(string, error)) {
	missed := func(entry string) {
		res.OpenConnectionsNotReached = append(res.OpenConnectionsNotReached, entry)
		warn("open_connections", errors.New(entry))
	}
	ctx = context.WithoutCancel(ctx)

	// Without the mark a replica's recheck still reads the session, but nothing
	// promises it will find the access ended.
	otherwise := "closes by its own recheck within 5 seconds"
	if !res.AccessTokensRevoked {
		otherwise = "and no revocation mark was written, so its connections may stay open"
	}

	pending := map[string]bool{}
	for _, id := range press.replicas {
		pending[id] = true
	}
	// Bounded by a count as well as by the deadline.
	for i := 0; len(pending) > 0 && i <= int(liveAckWait/liveAckPoll); i++ {
		raw, err := s.cutRedis().LPop(ctx, liveAckKeyPrefix+press.ack).Result()
		switch {
		case err == nil:
			var ack liveCutAck
			if json.Unmarshal([]byte(raw), &ack) == nil {
				res.OpenConnectionsClosed += ack.Closed
				delete(pending, ack.Replica)
			}
			continue
		case !errors.Is(err, goredis.Nil):
			s.logger.Warn("kill-switch: the replicas' answers could not be read", zap.Error(err))
		}
		if !time.Now().Before(press.deadline) {
			break
		}
		time.Sleep(liveAckPoll)
	}
	res.OpenConnectionsClosed += s.live.closedSince(press.userID, press.started)

	if press.err != nil {
		missed(fmt.Sprintf("other replicas not signalled (%v): %s", press.err, otherwise))
	}
	for _, id := range press.replicas {
		if pending[id] {
			missed(fmt.Sprintf("replica %s did not answer: %s", id, otherwise))
		}
	}

	if len(proxyRouteIDs) == 0 {
		return
	}
	rows, err := s.db.Pool.Query(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore kill switch on one user; names the pool-backed routes among the sessions it just ended, by primary key
		`SELECT name FROM proxy_routes WHERE id::text = ANY($1) AND upstream_pool_id IS NOT NULL ORDER BY name`,
		proxyRouteIDs)
	if err != nil {
		missed(fmt.Sprintf("edge-carried routes could not be listed (%v)", err))
		return
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			missed(fmt.Sprintf("edge-carried routes could not be listed (%v)", err))
			return
		}
		missed(fmt.Sprintf("route %q: the data path is at the edge; open connections not closed", name))
	}
	if err := rows.Err(); err != nil {
		missed(fmt.Sprintf("edge-carried routes could not be listed (%v)", err))
	}
}
