package access

import (
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// What a person sends on an open connection (a WebSocket frame, a part of an
// upload) records the use of the login session too, and of no other.
func TestWhatAPersonSendsCountsForTheirLoginSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	p := newLiveProxy(t, f, e, newLiveUpstream(t))
	route, _ := p.route("login-seen")
	sid, other := f.loginSession(t, f.userA), f.loginSession(t, f.userA)
	s := p.sessionFrom(f.userA, route, sid)
	f.liveExec(t, `UPDATE sessions SET last_seen_at = NOW() - interval '1 hour' WHERE id IN ($1::uuid, $2::uuid)`, sid, other)

	age := func(id string) time.Duration {
		t.Helper()
		var at time.Time
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT last_seen_at FROM sessions WHERE id = $1::uuid`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return time.Since(at)
	}
	e.svc.touchSessionByHash(hashToken(s.token))
	if got := age(sid); got > time.Minute {
		t.Errorf("the login session in use was last seen %s ago", got)
	}
	if got := age(other); got < 30*time.Minute {
		t.Errorf("another login session was recorded as used: last seen %s ago", got)
	}
}
