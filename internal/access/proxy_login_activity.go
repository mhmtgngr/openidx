package access

import (
	"context"

	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// markLoginSessionUsed records that the login session a proxy session was
// signed in from is in use.
//
// The proxy reads that session's revoked_session marker (cookieSession), so
// OpenIDX's idle sweep ends application sessions too. The sweep reads
// sessions.last_seen_at, which a refresh moves and the proxy, holding no
// refresh token, otherwise would not: a sign-in in constant use through the
// proxy would be ended as idle. The callers are the two places that slide the
// proxy session's own idle window, so what counts here is what counts there.
// A session that is revoked or past its expiry is left as it is.
func (s *Service) markLoginSessionUsed(ctx context.Context, sid string) {
	if sid == "" || s.db == nil || s.db.Pool == nil {
		return
	}
	if _, err := s.db.Pool.Exec(orgctx.WithBypassRLS(ctx),
		//orgscope:ignore proxy data-plane activity heartbeat; the login session by its primary key, named by the proxy session signed in from it
		`UPDATE sessions SET last_seen_at = NOW()
		  WHERE id = $1::uuid AND COALESCE(revoked, false) = false AND expires_at > NOW()`, sid); err != nil {
		s.logger.Warn("the use of a login session through the proxy was not recorded; the idle sweep may end it early",
			logsafe.String("login_session_id", sid), zap.Error(err))
	}
}
