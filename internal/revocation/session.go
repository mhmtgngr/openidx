package revocation

import (
	"context"
	"errors"

	"github.com/redis/go-redis/v9"
)

// sessionRevokedPrefix begins the marker of one ended login session. Every
// control that ends a login session writes it, under the session's id (the
// token's sid claim).
const sessionRevokedPrefix = "revoked_session:"

// IsSessionRevoked reports whether the login session sessionID has been ended.
// An error means the question could not be answered: every caller must fail
// closed on it.
func IsSessionRevoked(ctx context.Context, client redis.UniversalClient, sessionID string) (bool, error) {
	if noClient(client) {
		return false, errors.New("revocation redis not configured")
	}
	n, err := client.Exists(ctx, sessionRevokedPrefix+sessionID).Result()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// SignalSessionEnded asks whoever carries an open connection admitted on the
// login session sessionID to look at it now. Call it after the marker is
// written. The error is dropped: the marker stands, and they read it on their
// own clock.
func SignalSessionEnded(ctx context.Context, client redis.UniversalClient, sessionID string) {
	if noClient(client) || sessionID == "" {
		return
	}
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cutPublishTimeout)
	defer cancel()
	_ = PublishCut(pctx, client, CutSignal{SessionID: sessionID})
}
