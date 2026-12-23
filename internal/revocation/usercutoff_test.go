package revocation

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// A proxy session is not a token. It carries the moment its holder signed in
// and no signature, so the proxy asks the one question it can answer from that
// date: has the user's revoke-all marker reached it? IsUserCutOff answers that
// and fails closed: every answer it cannot give is an error, never "not cut".

func TestIsUserCutOff(t *testing.T) {
	ctx := context.Background()
	mini := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	const user = "11111111-0000-0000-0000-000000000001"
	const other = "11111111-0000-0000-0000-000000000002"
	const base = int64(1_750_000_000)
	signedIn := IssuedAt{Seconds: base, GrantedMicros: base*1e6 + 250_000}
	setMarker := func(id string, at time.Time) {
		t.Helper()
		if err := client.Set(ctx, UserTokensRevokedAtKey(id), MarkerValue(at), MarkerTTL).Err(); err != nil {
			t.Fatalf("write a marker: %v", err)
		}
	}

	// Allowed: nothing to read, or a marker that is older than the session.
	if cut, err := IsUserCutOff(ctx, client, user, signedIn); err != nil || cut {
		t.Errorf("no marker: cut=%v err=%v, want false and no error", cut, err)
	}
	setMarker(user, time.Unix(base-1, 0))
	if cut, err := IsUserCutOff(ctx, client, user, signedIn); err != nil || cut {
		t.Errorf("a marker before the session: cut=%v err=%v, want false and no error", cut, err)
	}
	setMarker(other, time.Unix(base+60, 0))
	if cut, err := IsUserCutOff(ctx, client, user, signedIn); err != nil || cut {
		t.Errorf("another user's marker: cut=%v err=%v, want false and no error", cut, err)
	}

	// Refused: a marker at or after the session's date, or an undated session
	// under any marker (it is older than every marker).
	setMarker(user, time.Unix(base, 250_000_000))
	if cut, err := IsUserCutOff(ctx, client, user, signedIn); err != nil || !cut {
		t.Errorf("a marker at the session's microsecond: cut=%v err=%v, want true", cut, err)
	}
	setMarker(user, time.Unix(base+1, 0))
	if cut, err := IsUserCutOff(ctx, client, user, signedIn); err != nil || !cut {
		t.Errorf("a marker after the session: cut=%v err=%v, want true", cut, err)
	}
	if cut, err := IsUserCutOff(ctx, client, user, IssuedAt{}); err != nil || !cut {
		t.Errorf("an undated session under a marker: cut=%v err=%v, want true", cut, err)
	}

	// Errors: an answer that cannot be given is never "not cut".
	if _, err := IsUserCutOff(ctx, nil, user, signedIn); err == nil {
		t.Error("a nil client: want an error")
	}
	var typedNil *redis.Client
	if _, err := IsUserCutOff(ctx, typedNil, user, signedIn); err == nil {
		t.Error("a nil *redis.Client inside the interface: want an error")
	}
	if _, err := IsUserCutOff(ctx, client, "", signedIn); err == nil {
		t.Error("an empty user id: want an error")
	}
	if err := client.Set(ctx, UserTokensRevokedAtKey(user), "not-a-time", MarkerTTL).Err(); err != nil {
		t.Fatalf("write a bad marker: %v", err)
	}
	if _, err := IsUserCutOff(ctx, client, user, signedIn); err == nil {
		t.Error("an unparseable marker: want an error")
	}
	mini.Close()
	if _, err := IsUserCutOff(ctx, client, other, signedIn); err == nil {
		t.Error("a Redis that cannot be reached: want an error")
	}
}
