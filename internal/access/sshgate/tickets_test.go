package sshgate

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// Both stores: a login opens as many times as it was issued for and no more,
// only with its password, and not after it has expired.
func TestTickets(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer client.Close()
	ctx := context.Background()
	for name, store := range map[string]Tickets{"memory": NewMemoryTickets(), "redis": RedisTickets{Client: client}} {
		user, password, err := store.Issue(ctx, Ticket{EntryID: "e", Uses: 2}, time.Minute)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := store.Redeem(ctx, user, "wrong"); err == nil {
			t.Errorf("%s: a wrong password was accepted", name)
		}
		for i := 0; i < 2; i++ {
			if got, err := store.Redeem(ctx, user, password); err != nil || got.EntryID != "e" {
				t.Errorf("%s: use %d: %v %v", name, i+1, got, err)
			}
		}
		if _, err := store.Redeem(ctx, user, password); err == nil {
			t.Errorf("%s: a spent login was accepted", name)
		}

		user, password, err = store.Issue(ctx, Ticket{EntryID: "e"}, 20*time.Millisecond)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		time.Sleep(40 * time.Millisecond)
		mr.FastForward(time.Second)
		if _, err := store.Redeem(ctx, user, password); err == nil {
			t.Errorf("%s: an expired login was accepted", name)
		}
	}
}
