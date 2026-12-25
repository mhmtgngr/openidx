package oauth

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// failFirstRead fails the first HMGET of a stored authorization request, as a
// connection blip does: the next read of the same key succeeds.
type failFirstRead struct{ failed bool }

func (h *failFirstRead) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) { return next(ctx, network, addr) }
}

func (h *failFirstRead) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if !h.failed && cmd.Name() == "hmget" {
			h.failed = true
			err := errors.New("connection reset")
			cmd.SetErr(err)
			return err
		}
		return next(ctx, cmd)
	}
}

func (h *failFirstRead) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

// The gate learns the client from a read of the stored request. When that read
// fails nothing can be judged, so no code is issued, whatever the flag says: a
// published route's assignment binds without it.
func TestConsentV2RefusesWhenTheRequestCannotBeReadForTheGate(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc, db := ssoSetupDB(t)
	x := uuid.New().String()
	ssoUser(t, db, ssoTestOrg, x)

	hook := &failFirstRead{}
	svc.redis.Client.AddHook(hook)
	w := consentV2(t, svc, x, "")
	if !hook.failed {
		t.Fatal("the read never failed: the test is not testing anything")
	}
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "temporarily_unavailable") {
		t.Errorf("want 503, got %d %s", w.Code, w.Body.String())
	}
	if n := codesMinted(t, svc); n != 0 {
		t.Errorf("%d codes minted with no assignment check", n)
	}
	// The same request once the store answers.
	if w := consentV2(t, svc, x, ""); w.Code != http.StatusOK {
		t.Errorf("a readable request: %d %s, want 200", w.Code, w.Body.String())
	}
}
