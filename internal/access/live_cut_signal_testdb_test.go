package access

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/openidx/openidx/internal/revocation"
)

// THE CUT IS SIGNALLED TO EVERY REPLICA, AND THE KILL SWITCH SAYS WHAT IT
// COULD NOT REACH.

func (p *liveProxy) killSwitch(user string) (KillSwitchResult, string) {
	p.t.Helper()
	code, body := p.e.do(p.f.userAdmin(p), http.MethodPost, "/api/v1/access/users/"+user+"/kill-switch", `{"reason":"compromise suspected"}`)
	if code != http.StatusOK {
		p.t.Fatalf("kill switch: %d %s", code, body)
	}
	var res KillSwitchResult
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		p.t.Fatalf("decode: %v: %s", err, body)
	}
	return res, body
}

func TestTheKillSwitchReachesEveryReplica(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	upstream := newLiveUpstream(t)

	replicas := func(t *testing.T) (a, b *liveProxy) {
		split := newSplitRedis(t)
		a = newLiveProxy(t, f, f.serveReplica(t, split.session, split.revoke), upstream)
		b = newLiveProxy(t, f, f.serveReplica(t, split.session, split.revoke), upstream)
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		a.e.svc.StartLiveCutSubscriber(ctx)
		return a, b
	}

	t.Run("signalled", func(t *testing.T) {
		a, b := replicas(t)
		b.e.svc.StartLiveCutSubscriber(t.Context())
		user := f.seedLiveUser(t, "signalled")
		route, host := a.route("signalled")
		target, bystander := a.session(user, route), a.session(f.superA, route)
		here := a.stream(host, target.token, "/events")
		there := []*liveConnection{b.websocket(host, target.token, true), b.stream(host, target.token, "/events")}
		others := b.stream(host, bystander.token, "/events")

		res, body := a.killSwitch(user)
		if res.OpenConnectionsClosed != 3 {
			t.Errorf("open connections closed: %d, want 3 (one here, two on the other replica): %s", res.OpenConnectionsClosed, body)
		}
		if !strings.Contains(body, `"open_connections_not_reached":[]`) {
			t.Errorf("nothing was out of reach, and the answer says otherwise: %s", body)
		}
		expectCut(t, append(there, here)...)
		others.flowing()
	})

	t.Run("a replica that hears nothing is named and closes by itself", func(t *testing.T) {
		a, b := replicas(t)
		// In the list of replicas, deaf to the signal.
		b.e.svc.announceReplica(context.Background())
		user := f.seedLiveUser(t, "deaf")
		route, host := a.route("deaf")
		events := b.stream(host, a.session(user, route).token, "/events")

		res, body := a.killSwitch(user)
		id := b.e.svc.live.replicaID()
		if len(res.OpenConnectionsNotReached) != 1 || !strings.Contains(res.OpenConnectionsNotReached[0], id) ||
			!strings.Contains(res.OpenConnectionsNotReached[0], "within 5 seconds") {
			t.Errorf("not reached %q, want the deaf replica %s: %s", res.OpenConnectionsNotReached, id, body)
		}
		if !strings.Contains(strings.Join(res.Warnings, "\n"), id) {
			t.Errorf("the warnings do not name the replica: %q", res.Warnings)
		}
		expectCut(t, events)
	})

	t.Run("a replica that has stopped is not waited for", func(t *testing.T) {
		a, b := replicas(t)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		b.e.svc.StartLiveCutSubscriber(ctx)
		list := a.e.svc.redis.RevocationDB()
		if n := list.ZCard(context.Background(), liveReplicasKey).Val(); n != 2 {
			t.Fatalf("replicas listed: %d, want 2", n)
		}
		stop()
		deadline := time.Now().Add(2 * time.Second)
		for list.ZCard(context.Background(), liveReplicasKey).Val() != 1 {
			if time.Now().After(deadline) {
				t.Fatal("the stopped replica stayed in the list")
			}
			time.Sleep(20 * time.Millisecond)
		}
		if res, body := a.killSwitch(f.seedLiveUser(t, "stopped")); len(res.OpenConnectionsNotReached) != 0 {
			t.Errorf("a stopped replica was reported out of reach: %s", body)
		}
	})

	t.Run("the signal carries no authority", func(t *testing.T) {
		a, b := replicas(t)
		b.e.svc.StartLiveCutSubscriber(t.Context())
		route, host := a.route("forged")
		s := a.session(f.superA, route)
		events := b.stream(host, s.token, "/events")
		rdb := a.e.svc.redis.RevocationDB()
		for _, sig := range []revocation.CutSignal{{UserID: f.superA}, {SessionID: s.id}, {UserID: f.superA, Ack: "x", From: "nobody"}} {
			if err := revocation.PublishCut(context.Background(), rdb, sig); err != nil {
				t.Fatal(err)
			}
		}
		if err := rdb.Publish(context.Background(), revocation.CutChannel, "not json").Err(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		events.flowing()
	})

	t.Run("signing out and revoking a session are signalled", func(t *testing.T) {
		a, b := replicas(t)
		b.e.svc.StartLiveCutSubscriber(t.Context())
		sub := a.e.svc.redis.RevocationDB().Subscribe(context.Background(), revocation.CutChannel)
		t.Cleanup(func() { _ = sub.Close() })
		if _, err := sub.Receive(context.Background()); err != nil {
			t.Fatal(err)
		}
		signals := sub.Channel()
		route, host := a.route("ended")
		revoked, out, kept := a.session(f.userA, route), a.session(f.operatorA, route), a.session(f.superA, route)
		conns := []*liveConnection{b.stream(host, revoked.token, "/events"), b.stream(host, out.token, "/events")}
		stays := b.stream(host, kept.token, "/events")

		expectSignal := func(session string) {
			t.Helper()
			select {
			case m := <-signals:
				sig, err := revocation.ParseCutSignal(m.Payload)
				if err != nil || sig.SessionID != session || sig.UserID != "" {
					t.Errorf("signal %q, want session %s: %v", m.Payload, session, err)
				}
			case <-time.After(2 * time.Second):
				t.Errorf("the end of session %s was not signalled", session)
			}
		}
		if code, body := a.e.do(f.userAdmin(a), http.MethodDelete, "/api/v1/access/sessions/"+revoked.id, ""); code != http.StatusOK {
			t.Fatalf("revoke: %d %s", code, body)
		}
		expectSignal(revoked.id)
		resp, err := a.request(host, out.token, "/access/.auth/logout")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		expectSignal(out.id)
		expectCut(t, conns...)
		stays.flowing()
	})
}

// THE DATA PATH OF A POOL-BACKED ROUTE IS AT THE EDGE, AND THE ANSWER SAYS SO.
func TestTheKillSwitchNamesTheRoutesItCannotClose(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	p := newLiveProxy(t, f, f.serve(t, f.db), newLiveUpstream(t))
	pooledRoute, pooledHost := p.route("pooled")
	plainRoute, _ := p.route("unpooled")
	var pool string
	if err := f.db.Pool.QueryRow(f.ctx, `INSERT INTO upstream_pools (name, org_id) VALUES ($1, $2::uuid) RETURNING id::text`,
		"live-"+f.suffix, f.orgA).Scan(&pool); err != nil {
		t.Fatalf("seed pool: %v", err)
	}
	f.liveExec(t, `UPDATE proxy_routes SET upstream_pool_id = $2::uuid WHERE id = $1::uuid`, pooledRoute, pool)

	edge := f.seedLiveUser(t, "edge")
	p.session(edge, pooledRoute)
	p.session(edge, plainRoute)
	res, body := p.killSwitch(edge)
	if len(res.OpenConnectionsNotReached) != 1 || !strings.Contains(res.OpenConnectionsNotReached[0], "pooled") ||
		!strings.Contains(res.OpenConnectionsNotReached[0], "data path is at the edge") {
		t.Errorf("not reached %q, want the route on %s alone: %s", res.OpenConnectionsNotReached, pooledHost, body)
	}

	plain := f.seedLiveUser(t, "plain")
	p.session(plain, plainRoute)
	if res, body := p.killSwitch(plain); len(res.OpenConnectionsNotReached) != 0 ||
		!strings.Contains(body, `"open_connections_not_reached":[]`) {
		t.Errorf("a user with no pool-backed route: %s", body)
	}
}
