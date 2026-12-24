package access

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/common/middleware"
)

// A ROUTE'S ABSOLUTE TIMEOUT ENDS ITS SESSIONS, and no route's session
// outlasts the 12 hours every session has.

// signInSession is the session the callback would create on host.
func signInSession(t *testing.T, f *adminGateFixture, e *adminGateEngine, host string) *ProxySession {
	t.Helper()
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodGet, "http://"+host+"/access/.auth/callback", nil)
	s, err := e.svc.createSession(c, map[string]interface{}{
		"sub": f.userA, "email": "user-a@example.test", middleware.OrgIDClaim: f.orgA,
	})
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	return s
}

func TestARoutesAbsoluteTimeoutBindsItsSessions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	p := newLiveProxy(t, f, e, newLiveUpstream(t))

	for _, tc := range []struct {
		name    string
		setting interface{}
		want    time.Duration
	}{
		{"zero", 0, 12 * time.Hour},
		{"negative", -5, 12 * time.Hour},
		{"longer-than-the-general-limit", 86400, 12 * time.Hour},
		{"one-hour", 3600, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := *p
			c.t = t
			route, host := c.route("abs-" + tc.name)
			f.liveExec(t, `UPDATE proxy_routes SET absolute_timeout = $2 WHERE id = $1::uuid`, route, tc.setting)
			s := signInSession(t, f, e, host)
			near := func(what string, got time.Duration) {
				if got < tc.want-10*time.Second || got > tc.want+time.Second {
					t.Errorf("%s: %s, want %s", what, got, tc.want)
				}
			}
			near("the session", time.Until(s.ExpiresAt))
			near("the cookie", time.Duration(s.AbsoluteTimeout())*time.Second)
			key := "proxy_session:" + hashToken(s.SessionToken)
			near("the stored session", e.svc.redis.Client.TTL(context.Background(), key).Val())
			raw, err := e.svc.redis.Client.Get(context.Background(), key).Bytes()
			if err != nil {
				t.Fatal(err)
			}
			var blob struct{ Expires int64 }
			if err := json.Unmarshal(raw, &blob); err != nil {
				t.Fatal(err)
			}
			near("the stored expiry", time.Until(time.Unix(blob.Expires, 0)))
			var row time.Time
			if err := f.db.Pool.QueryRow(f.ctx, `SELECT expires_at FROM proxy_sessions WHERE id = $1::uuid`, s.ID).Scan(&row); err != nil {
				t.Fatal(err)
			}
			near("the row", time.Until(row))
		})
	}

	t.Run("refused-and-cut-when-it-is-reached", func(t *testing.T) {
		c := *p
		c.t = t
		short, shortHost := c.route("abs-short")
		f.liveExec(t, `UPDATE proxy_routes SET absolute_timeout = 6 WHERE id = $1::uuid`, short)
		_, longHost := c.route("abs-long")
		s, kept := signInSession(t, f, e, shortHost), signInSession(t, f, e, longHost)
		events := c.stream(shortHost, s.SessionToken, "/events")
		keptEvents := c.stream(longHost, kept.SessionToken, "/events")
		if got := c.appStatus(t, shortHost, s.SessionToken); got != http.StatusOK {
			t.Fatalf("before the timeout: %d", got)
		}
		select {
		case <-events.over:
		case <-time.After(6*time.Second + cutDeadline):
			t.Fatal("the open stream outlived the route's absolute timeout")
		}
		time.Sleep(time.Until(s.ExpiresAt) + 1100*time.Millisecond)
		if got := c.appStatus(t, shortHost, s.SessionToken); got != http.StatusFound && got != http.StatusUnauthorized {
			t.Errorf("after the timeout: %d, want the session refused", got)
		}
		if got := c.appStatus(t, longHost, kept.SessionToken); got != http.StatusOK {
			t.Errorf("a route without one: %d, want 200", got)
		}
		keptEvents.flowing()
	})
}
