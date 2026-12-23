package governance

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/revocation"
)

func TestAnAccessReviewsRevocationIsSignalled(t *testing.T) {
	mini := miniredis.RunT(t)
	rc := goredis.NewClient(&goredis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = rc.Close() })
	s := &Service{redis: &database.RedisClient{Client: rc}, logger: zap.NewNop()}
	ctx := context.Background()
	sub := rc.Subscribe(ctx, revocation.CutChannel)
	t.Cleanup(func() { _ = sub.Close() })
	if _, err := sub.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	s.killUserSessions(ctx, "user-1", "access_review")
	if !mini.Exists(revocation.UserTokensRevokedAtKey("user-1")) {
		t.Fatal("the mark was not written")
	}
	select {
	case <-sub.Channel():
	case <-time.After(2 * time.Second):
		t.Error("the revocation was not signalled to the proxy replicas")
	}
}
