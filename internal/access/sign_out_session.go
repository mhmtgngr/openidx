package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/orgctx"
)

// endSignedOutSession ends the proxy session the signed-out cookie names.
//
// The session store is what the proxy reads on every request, so the session is
// removed there first, by the cookie's token hash, whatever the database says:
// a sign-out that only looked the row up left the token working whenever the
// lookup failed. An error means the session store could not be written and the
// session still works: the caller must not report a sign-out. The row is the
// record of it; a failure there is logged.
func (s *Service) endSignedOutSession(ctx context.Context, cookie string) error {
	if s.redis == nil || s.redis.Client == nil {
		return errors.New("the proxy session store is not configured")
	}
	tokenHash := hashToken(cookie)
	key := "proxy_session:" + tokenHash

	// The session's id, for the cut signal; the row gives it too.
	var blob struct {
		ID string `json:"id"`
	}
	if raw, err := s.redis.Client.Get(ctx, key).Bytes(); err == nil {
		_ = json.Unmarshal(raw, &blob)
	} else if !errors.Is(err, goredis.Nil) {
		s.logger.Warn("sign-out could not read the session before ending it", zap.Error(err))
	}
	if err := s.redis.Client.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("remove the session from the session store: %w", err)
	}

	if s.db != nil && s.db.Pool != nil {
		var id string
		err := s.db.Pool.QueryRow(orgctx.WithBypassRLS(ctx),
			//orgscope:ignore proxy data-plane logout; the session by its globally unique session_token hash, pre-org-resolution
			"UPDATE proxy_sessions SET revoked=true WHERE session_token=$1 RETURNING id::text", tokenHash).Scan(&id)
		switch {
		case err == nil:
			blob.ID = id
		case !errors.Is(err, pgx.ErrNoRows):
			s.logger.Error("sign-out ended the session but could not mark its row revoked", zap.Error(err))
		}
	}
	if blob.ID != "" {
		s.signalSessionCut(ctx, blob.ID)
	}
	return nil
}
