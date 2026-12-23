package revocation

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// THE CUT SIGNAL.
//
// The marks this package writes are what refuses a cut user. A process that is
// carrying a connection for that user reads them again on its own clock; the
// signal only says "look now", so that the connection closes at once instead of
// at the next look. It carries no authority: whoever hears it judges again from
// the marks and the database, and a signal that is lost costs a few seconds.

// CutChannel is the pub/sub channel of the revocation Redis that carries the
// signal.
const CutChannel = "openidx:access:cut"

// cutPublishTimeout bounds the publish a sever makes after its mark.
const cutPublishTimeout = time.Second

// CutSignal names what to look at again: a user's connections, or one session's.
type CutSignal struct {
	UserID    string `json:"user_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	// Ack, when set, asks each listener to report under this id what it closed.
	Ack string `json:"ack,omitempty"`
	// From is the replica that asks, which does not answer itself.
	From string `json:"from,omitempty"`
	// AgeMillis is how long before this publish the cut began, so that a
	// listener counts what it had already closed for it without comparing clocks.
	AgeMillis int64 `json:"age_ms,omitempty"`
}

// PublishCut sends sig to whoever is listening.
func PublishCut(ctx context.Context, client redis.UniversalClient, sig CutSignal) error {
	if noClient(client) {
		return errors.New("no redis client: the cut is not signalled")
	}
	payload, err := json.Marshal(sig)
	if err != nil {
		return err
	}
	return client.Publish(ctx, CutChannel, payload).Err()
}

// ParseCutSignal reads a message of CutChannel.
func ParseCutSignal(payload string) (CutSignal, error) {
	var sig CutSignal
	err := json.Unmarshal([]byte(payload), &sig)
	return sig, err
}
