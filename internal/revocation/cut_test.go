package revocation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func cutListener(t *testing.T, client *redis.Client) <-chan *redis.Message {
	t.Helper()
	sub := client.Subscribe(context.Background(), CutChannel)
	t.Cleanup(func() { _ = sub.Close() })
	if _, err := sub.Receive(context.Background()); err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	return sub.Channel()
}

// A CUT IS SIGNALLED, AND THE SIGNAL NAMES WHOM TO LOOK AT AGAIN.
func TestRevokeUserTokensSignalsTheCut(t *testing.T) {
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	got := cutListener(t, client)

	if err := RevokeUserTokens(context.Background(), client, "user-1"); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		sig, err := ParseCutSignal(m.Payload)
		if err != nil || sig.UserID != "user-1" || sig.Ack != "" {
			t.Fatalf("signal %q: %+v %v", m.Payload, sig, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the revocation was not signalled")
	}
}

type failCommand struct{ name string }

func (failCommand) DialHook(next redis.DialHook) redis.DialHook { return next }
func (failCommand) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}
func (h failCommand) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if cmd.Name() == h.name {
			err := errors.New("injected: " + h.name + " failed")
			cmd.SetErr(err)
			return err
		}
		return next(ctx, cmd)
	}
}

// THE SIGNAL IS A HINT: LOSING IT DOES NOT FAIL THE SEVER, AND A SEVER THAT
// FAILED SIGNALS NOTHING.
func TestTheCutSignalNeitherFailsNorReplacesTheMark(t *testing.T) {
	mini := miniredis.RunT(t)
	listener := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = listener.Close() })
	got := cutListener(t, listener)

	noPublish := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	noPublish.AddHook(failCommand{name: "publish"})
	t.Cleanup(func() { _ = noPublish.Close() })
	if err := RevokeUserTokens(context.Background(), noPublish, "user-2"); err != nil {
		t.Fatalf("a failed publish failed the sever: %v", err)
	}
	if !mini.Exists(UserTokensRevokedAtKey("user-2")) {
		t.Fatal("the mark was not written")
	}

	noSet := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	noSet.AddHook(failCommand{name: "set"})
	t.Cleanup(func() { _ = noSet.Close() })
	if err := RevokeUserTokens(context.Background(), noSet, "user-3"); err == nil {
		t.Fatal("a mark that was not written was reported as written")
	}
	select {
	case m := <-got:
		t.Fatalf("signalled %q although no mark was written in either case", m.Payload)
	case <-time.After(300 * time.Millisecond):
	}
}
