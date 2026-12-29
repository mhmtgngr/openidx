package sshgate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"golang.org/x/crypto/bcrypt"
)

// Ticket is what a one-time gate login stands for. It holds no credential of
// the target: the gate reads that from the vault when the ticket is redeemed.
type Ticket struct {
	OrgID     string   `json:"org_id"`
	EntryID   string   `json:"entry_id"`
	SessionID string   `json:"session_id"`
	UserID    string   `json:"user_id"`
	Roles     []string `json:"roles,omitempty"`
	// Uses is how many logins the ticket opens: one, or two when the session
	// also transfers files, which guacd logs in for a second time.
	Uses int `json:"uses"`
}

// Tickets issues and redeems one-time gate logins.
type Tickets interface {
	Issue(ctx context.Context, t Ticket, ttl time.Duration) (user, password string, err error)
	Redeem(ctx context.Context, user, password string) (Ticket, error)
}

// ErrNoTicket is a login that is unknown, spent, expired or wrong.
var ErrNoTicket = errors.New("no such gate login")

type storedTicket struct {
	Ticket
	Hash string `json:"hash"`
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func newLogin(t Ticket) (user, password string, st storedTicket, err error) {
	if t.Uses < 1 {
		t.Uses = 1
	}
	if user, err = randomHex(12); err != nil {
		return
	}
	user = "g" + user
	if password, err = randomHex(32); err != nil {
		return
	}
	// The lowest cost: the password is 32 random bytes, which no one guesses.
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		return
	}
	return user, password, storedTicket{Ticket: t, Hash: string(hash)}, nil
}

func (s storedTicket) passwordIs(p string) bool {
	return bcrypt.CompareHashAndPassword([]byte(s.Hash), []byte(p)) == nil
}

// MemoryTickets keeps tickets in this process: for a single replica.
type MemoryTickets struct {
	mu sync.Mutex
	m  map[string]*memoryTicket
}

type memoryTicket struct {
	storedTicket
	expires time.Time
	used    int
}

// NewMemoryTickets returns an empty store.
func NewMemoryTickets() *MemoryTickets { return &MemoryTickets{m: map[string]*memoryTicket{}} }

// Issue implements Tickets.
func (s *MemoryTickets) Issue(_ context.Context, t Ticket, ttl time.Duration) (string, string, error) {
	user, password, st, err := newLogin(t)
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for u, old := range s.m {
		if time.Now().After(old.expires) {
			delete(s.m, u)
		}
	}
	s.m[user] = &memoryTicket{storedTicket: st, expires: time.Now().Add(ttl)}
	return user, password, nil
}

// Redeem implements Tickets.
func (s *MemoryTickets) Redeem(_ context.Context, user, password string) (Ticket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.m[user]
	if !ok || time.Now().After(st.expires) || !st.passwordIs(password) {
		return Ticket{}, ErrNoTicket
	}
	st.used++
	if st.used >= st.Uses {
		delete(s.m, user)
	}
	return st.Ticket, nil
}

// RedisTickets keeps tickets in Redis, so that whichever replica guacd reaches
// can redeem them.
type RedisTickets struct{ Client *redis.Client }

const ticketKey = "openidx:sshgate:ticket:"

// Issue implements Tickets.
func (s RedisTickets) Issue(ctx context.Context, t Ticket, ttl time.Duration) (string, string, error) {
	user, password, st, err := newLogin(t)
	if err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return "", "", err
	}
	if err := s.Client.Set(ctx, ticketKey+user, raw, ttl).Err(); err != nil {
		return "", "", err
	}
	return user, password, nil
}

// Redeem implements Tickets. Uses are counted by an atomic increment, so two
// replicas cannot both spend the last one.
func (s RedisTickets) Redeem(ctx context.Context, user, password string) (Ticket, error) {
	raw, err := s.Client.Get(ctx, ticketKey+user).Bytes()
	if errors.Is(err, redis.Nil) {
		return Ticket{}, ErrNoTicket
	}
	if err != nil {
		return Ticket{}, err
	}
	var st storedTicket
	if err := json.Unmarshal(raw, &st); err != nil || !st.passwordIs(password) {
		return Ticket{}, ErrNoTicket
	}
	used := ticketKey + user + ":used"
	pipe := s.Client.TxPipeline()
	n := pipe.Incr(ctx, used)
	pipe.Expire(ctx, used, time.Hour)
	if _, err := pipe.Exec(ctx); err != nil {
		return Ticket{}, err
	}
	if n.Val() > int64(st.Uses) {
		return Ticket{}, ErrNoTicket
	}
	return st.Ticket, nil
}
