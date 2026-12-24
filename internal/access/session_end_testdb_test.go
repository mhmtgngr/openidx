package access

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	goredis "github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	adminsvc "github.com/openidx/openidx/internal/admin"
	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	identitysvc "github.com/openidx/openidx/internal/identity"
	"github.com/openidx/openidx/internal/revocation"
)

// ENDING A SESSION ENDS THE APPLICATION SESSIONS SIGNED IN FROM IT.
//
// A proxy session carries the id of the OpenIDX login session it was signed in
// from. Every control that ends a login session publishes its
// revoked_session marker; the proxy reads it on each cookie request and on
// each look at an open connection. The writers here are the ones the console
// uses, over the fixture's database and revocation store.

// loginSession writes a login session row for user and returns its id.
func (f *adminGateFixture) loginSession(t *testing.T, user string) string {
	t.Helper()
	id := uuid.NewString()
	f.liveExec(t, `INSERT INTO sessions (id, user_id, client_id, expires_at, org_id)
		VALUES ($1::uuid, $2::uuid, 'access-proxy', NOW() + INTERVAL '1 day', $3::uuid)`, id, user, f.orgA)
	return id
}

// sessionFrom is a proxy session on route signed in from the login session sid.
func (p *liveProxy) sessionFrom(user, route, sid string) liveProxySession {
	p.t.Helper()
	s := p.session(user, route)
	rc := p.e.svc.redis.Client
	key := "proxy_session:" + hashToken(s.token)
	raw, err := rc.Get(context.Background(), key).Bytes()
	if err != nil {
		p.t.Fatal(err)
	}
	var blob map[string]interface{}
	if err := json.Unmarshal(raw, &blob); err != nil {
		p.t.Fatal(err)
	}
	blob["sid"] = sid
	raw, _ = json.Marshal(blob)
	if err := rc.Set(context.Background(), key, raw, time.Hour).Err(); err != nil {
		p.t.Fatal(err)
	}
	return s
}

// adminAPI is the admin service's route table, called as an administrator of
// organization A.
func (f *adminGateFixture) adminAPI(t *testing.T, e *adminGateEngine) func(method, path string) (int, string) {
	t.Helper()
	svc := adminsvc.NewService(f.db, e.svc.redis, &config.Config{Environment: "production"}, zap.NewNop())
	r := gin.New()
	g := r.Group("", func(c *gin.Context) {
		c.Set("user_id", f.adminA)
		c.Set("org_id", f.orgA)
		c.Set("roles", []string{"admin"})
		c.Request = c.Request.WithContext(orgctx.With(c.Request.Context(), orgctx.Org{ID: f.orgA}))
		c.Next()
	})
	adminsvc.RegisterRoutes(g, svc)
	return func(method, path string) (int, string) {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w.Code, w.Body.String()
	}
}

// appStatus is the status of one page of the application for the session.
func (p *liveProxy) appStatus(t *testing.T, host, token string) int {
	t.Helper()
	resp, err := p.request(host, token, "/page")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestRevokingALoginSessionEndsItsApplicationSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	p := newLiveProxy(t, f, e, newLiveUpstream(t))
	api := f.adminAPI(t, e)
	route, host := p.route("sid")

	ident := identitysvc.NewService(f.db, e.svc.redis, &config.Config{Environment: "production"}, zap.NewNop())
	for _, tc := range []struct {
		name string
		end  func(t *testing.T, sid string)
	}{
		{"the-sessions-page", func(t *testing.T, sid string) {
			if code, body := api(http.MethodDelete, "/sessions/"+sid); code != http.StatusOK {
				t.Fatalf("revoke the session: %d %s", code, body)
			}
		}},
		{"terminate-session", func(t *testing.T, sid string) {
			ctx := orgctx.With(context.Background(), orgctx.Org{ID: f.orgA})
			if err := ident.TerminateSession(ctx, sid); err != nil {
				t.Fatalf("terminate the session: %v", err)
			}
		}},
		{"marker-alone", func(t *testing.T, sid string) {
			if err := e.svc.redis.RevocationDB().Set(context.Background(), "revoked_session:"+sid, "1", time.Hour).Err(); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := *p
			c.t = t
			user := f.seedLiveUser(t, tc.name)
			ended, kept := f.loginSession(t, user), f.loginSession(t, user)
			colleague := f.loginSession(t, f.superA)
			mine, other := c.sessionFrom(user, route, ended), c.sessionFrom(user, route, kept)
			theirs := c.sessionFrom(f.superA, route, colleague)
			events := c.stream(host, mine.token, "/events")
			otherEvents, theirEvents := c.stream(host, other.token, "/events"), c.stream(host, theirs.token, "/events")
			events.flowing()
			if got := c.appStatus(t, host, mine.token); got != http.StatusOK {
				t.Fatalf("before the revoke: %d", got)
			}

			// The signal names the login session, so that a replica looks at once.
			sub := e.svc.redis.RevocationDB().Subscribe(context.Background(), revocation.CutChannel)
			defer sub.Close()
			if _, err := sub.Receive(context.Background()); err != nil {
				t.Fatal(err)
			}
			tc.end(t, ended)
			expectCut(t, events)
			if tc.name != "marker-alone" {
				select {
				case m := <-sub.Channel():
					sig, err := revocation.ParseCutSignal(m.Payload)
					if err != nil || sig.SessionID != ended {
						t.Errorf("the cut signal: %q, %v; want the session %s", m.Payload, err, ended)
					}
				case <-time.After(2 * time.Second):
					t.Error("no cut signal was published for the ended session")
				}
			}

			if got := c.appStatus(t, host, mine.token); got != http.StatusUnauthorized && got != http.StatusFound {
				t.Errorf("after the revoke: %d, want the session refused", got)
			}
			if f.blobStored(t, e, mine) {
				t.Error("the proxy session of the ended login session is still stored")
			}
			for _, s := range []liveProxySession{other, theirs} {
				if got := c.appStatus(t, host, s.token); got != http.StatusOK {
					t.Errorf("a session from another login session: %d, want 200", got)
				}
			}
			otherEvents.flowing()
			theirEvents.flowing()
		})
	}

	// The request that meets the marker first is answered as an ended session.
	t.Run("the-first-request-is-401", func(t *testing.T) {
		c := *p
		c.t = t
		sid := f.loginSession(t, f.userA)
		s := c.sessionFrom(f.userA, route, sid)
		if code, body := api(http.MethodDelete, "/sessions/"+sid); code != http.StatusOK {
			t.Fatalf("revoke the session: %d %s", code, body)
		}
		if got := c.appStatus(t, host, s.token); got != http.StatusUnauthorized {
			t.Errorf("got %d, want 401", got)
		}
		if !f.rowRevoked(t, s.id) {
			t.Error("the proxy session row is not marked revoked")
		}
	})
}

func TestRevokingAllSessionsEndsEveryApplicationSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	p := newLiveProxy(t, f, e, newLiveUpstream(t))
	api := f.adminAPI(t, e)
	route, host := p.route("all")

	user := f.seedLiveUser(t, "all")
	first := p.sessionFrom(user, route, f.loginSession(t, user))
	second := p.sessionFrom(user, route, f.loginSession(t, user))
	undated := p.session(user, route) // carries no login session id
	theirs := p.sessionFrom(f.superA, route, f.loginSession(t, f.superA))
	open := []*liveConnection{p.stream(host, first.token, "/events"), p.stream(host, second.token, "/events"), p.stream(host, undated.token, "/events")}
	kept := p.stream(host, theirs.token, "/events")

	// A user of another organization is not marked by this organization's administrator.
	if code, body := api(http.MethodDelete, "/users/"+f.adminB+"/sessions"); code >= 500 {
		t.Fatalf("revoke all for another organization's user: %d %s", code, body)
	}
	if n, _ := e.svc.redis.RevocationDB().Exists(context.Background(), revocation.UserTokensRevokedAtKey(f.adminB)).Result(); n != 0 {
		t.Error("another organization's user was marked")
	}

	if code, body := api(http.MethodDelete, "/users/"+user+"/sessions"); code != http.StatusOK {
		t.Fatalf("revoke all sessions: %d %s", code, body)
	}
	expectCut(t, open...)
	for _, s := range []liveProxySession{first, second, undated} {
		if got := p.appStatus(t, host, s.token); got != http.StatusUnauthorized && got != http.StatusFound {
			t.Errorf("after revoke-all: %d, want the session refused", got)
		}
	}
	if got := p.appStatus(t, host, theirs.token); got != http.StatusOK {
		t.Errorf("the colleague: %d, want 200", got)
	}
	kept.flowing()
}

func TestAnUnreadableSessionMarkerRefusesAndCuts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	upstream := newLiveUpstream(t)
	split := newSplitRedis(t)
	fault := &markerFault{}
	split.revoke.AddHook(fault)
	p := newLiveProxy(t, f, f.serveReplica(t, split.session, split.revoke), upstream)
	route, host := p.route("unreadable")
	s := p.sessionFrom(f.userA, route, f.loginSession(t, f.userA))
	events := p.stream(host, s.token, "/events")
	if got := p.appStatus(t, host, s.token); got != http.StatusOK {
		t.Fatalf("readable: %d", got)
	}

	fault.on.Store(true)
	tag := nextTag()
	resp, err := p.request(host, s.token, "/events?tag="+tag)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("unreadable marker: %d, want 503", resp.StatusCode)
	}
	select {
	case <-upstream.ended(tag):
		t.Error("the application was reached")
	case <-time.After(500 * time.Millisecond):
	}
	expectCut(t, events)
	if !f.blobStored(t, p.e, s) {
		t.Error("an unreadable marker ended the session; it can only refuse it")
	}
}

// markerFault fails every EXISTS of a revoked-session marker.
type markerFault struct{ readFault }

func (h *markerFault) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if h.on.Load() && cmd.Name() == "exists" {
			if args := cmd.Args(); len(args) > 1 && strings.HasPrefix(args[1].(string), "revoked_session:") {
				err := errInjected
				cmd.SetErr(err)
				return err
			}
		}
		return next(ctx, cmd)
	}
}

// A device revoke ends the login sessions behind the device's refresh tokens,
// and with them the application sessions signed in from them.
func TestRevokingADeviceEndsTheApplicationSessionsOfItsSignIns(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	p := newLiveProxy(t, f, e, newLiveUpstream(t))
	route, host := p.route("device")
	onDevice, elsewhere := f.loginSession(t, f.userA), f.loginSession(t, f.userA)
	mine, other := p.sessionFrom(f.userA, route, onDevice), p.sessionFrom(f.userA, route, elsewhere)
	agent := "agent-" + f.suffix
	f.liveExec(t, `INSERT INTO oauth_refresh_tokens (token, client_id, user_id, scope, expires_at, org_id, session_id, agent_id)
		VALUES ($1, 'access-proxy', $2::uuid, 'openid', NOW() + INTERVAL '1 day', $3::uuid, $4::uuid, $5)`,
		"rt-"+f.suffix, f.userA, f.orgA, onDevice, agent)
	events := p.stream(host, mine.token, "/events")

	res := &DeviceRevokeResult{}
	e.svc.revokeDeviceTokens(f.ctx, f.orgA, agent, res, func(step string, err error) { t.Errorf("%s: %v", step, err) })
	expectCut(t, events)
	if got := p.appStatus(t, host, mine.token); got != http.StatusUnauthorized && got != http.StatusFound {
		t.Errorf("the device's session: %d, want refused", got)
	}
	if got := p.appStatus(t, host, other.token); got != http.StatusOK {
		t.Errorf("a session signed in elsewhere: %d, want 200", got)
	}
}
