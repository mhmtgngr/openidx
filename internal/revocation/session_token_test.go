package revocation

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// Ending one session stops the access tokens issued in it, and only those.
func TestATokenEndsWithItsSession(t *testing.T) {
	ctx := context.Background()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	if err := client.Set(ctx, sessionRevokedPrefix+"ended", "1", time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	for session, want := range map[string]bool{"ended": true, "alive": false, "": false} {
		got, err := IsAccessTokenRevoked(ctx, client, "token", "user", IssuedAt{Seconds: time.Now().Unix(), SessionID: session})
		if err != nil || got != want {
			t.Errorf("session %q: revoked=%v err=%v, want %v", session, got, err, want)
		}
	}
	mini.Close()
	if _, err := IsAccessTokenRevoked(ctx, client, "token", "user", IssuedAt{SessionID: "alive"}); err == nil {
		t.Error("an unreachable Redis was taken for an answer")
	}
}
