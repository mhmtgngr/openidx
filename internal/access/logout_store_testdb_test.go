package access

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	goredis "github.com/redis/go-redis/v9"

	"github.com/openidx/openidx/internal/common/database"
)

// SIGNING OUT ENDS THE SESSION, OR SAYS THAT IT DID NOT.

var errInjected = errors.New("injected: redis cannot answer")

// delFault fails every DEL of a proxy session, as a store that cannot be
// written does.
type delFault struct{ on atomic.Bool }

func (h *delFault) DialHook(next goredis.DialHook) goredis.DialHook { return next }

func (h *delFault) ProcessPipelineHook(next goredis.ProcessPipelineHook) goredis.ProcessPipelineHook {
	return next
}

func (h *delFault) ProcessHook(next goredis.ProcessHook) goredis.ProcessHook {
	return func(ctx context.Context, cmd goredis.Cmder) error {
		if h.on.Load() && cmd.Name() == "del" {
			cmd.SetErr(errInjected)
			return errInjected
		}
		return next(ctx, cmd)
	}
}

// signOutWith calls the sign-out handler of svc as a page of host would.
func signOutWith(svc *Service, host, token string) *httptest.ResponseRecorder {
	r := gin.New()
	r.POST("/access/.auth/logout", svc.handleLogout)
	req := httptest.NewRequest(http.MethodPost, "http://"+host+"/access/.auth/logout", nil)
	req.AddCookie(&http.Cookie{Name: liveTestCookie, Value: token})
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func cookieCleared(w *httptest.ResponseRecorder) bool {
	for _, c := range w.Result().Cookies() {
		if strings.Contains(c.Name, "proxy") && c.MaxAge < 0 {
			return true
		}
	}
	return false
}

func TestSigningOutEndsTheSessionWhenTheDatabaseIsDown(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	p := newLiveProxy(t, f, e, newLiveUpstream(t))
	route, host := p.route("logout-db")
	s, other := p.session(f.userA, route), p.session(f.userA, route)
	events := p.stream(host, s.token, "/events")
	events.flowing()

	gone, err := database.NewPostgres(f.db.Pool.Raw().Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	broken := NewService(gone, e.svc.redis, e.svc.config, e.svc.logger)
	w := signOutWith(broken, host, s.token)
	if w.Code != http.StatusSeeOther || !cookieCleared(w) {
		t.Errorf("sign out with the database down: %d, cookie cleared %v", w.Code, cookieCleared(w))
	}
	if f.blobStored(t, e, s) {
		t.Error("the session is still stored: the token still works")
	}
	expectCut(t, events)
	if !f.blobStored(t, e, other) {
		t.Error("another session of the person was ended")
	}
}

func TestSigningOutThatCannotEndTheSessionSaysSo(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	split := newSplitRedis(t)
	fault := &delFault{}
	split.session.AddHook(fault)
	p := newLiveProxy(t, f, f.serveReplica(t, split.session, split.revoke), newLiveUpstream(t))
	route, host := p.route("logout-store")
	s := p.session(f.userA, route)

	fault.on.Store(true)
	w := signOutWith(p.e.svc, host, s.token)
	if w.Code != http.StatusServiceUnavailable || cookieCleared(w) {
		t.Errorf("sign out with the session store unwritable: %d, cookie cleared %v; want 503 and the cookie kept", w.Code, cookieCleared(w))
	}
	if !f.blobStored(t, p.e, s) {
		t.Fatal("the fault did not hold")
	}
	// The person retries once the store answers.
	fault.on.Store(false)
	w = signOutWith(p.e.svc, host, s.token)
	if w.Code != http.StatusSeeOther || !cookieCleared(w) || f.blobStored(t, p.e, s) || !f.rowRevoked(t, s.id) {
		t.Errorf("the retry: %d, cookie cleared %v, stored %v, row revoked %v",
			w.Code, cookieCleared(w), f.blobStored(t, p.e, s), f.rowRevoked(t, s.id))
	}
}

// On an application host the route is read before sign-out is served. With the
// database down that read fails, and sign-out is served all the same; nothing
// else on the host is.
func TestSigningOutOnAnApplicationHostWithTheDatabaseDown(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	p := newLiveProxy(t, f, e, newLiveUpstream(t))
	route, host := p.route("logout-host-db")
	s := p.session(f.userA, route)

	gone, err := database.NewPostgres(f.db.Pool.Raw().Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	h := NewService(gone, e.svc.redis, e.svc.config, e.svc.logger).HostHandler(e.r, nil, gin.Recovery())
	send := func(method, path, site string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://"+host+path, nil)
		req.AddCookie(&http.Cookie{Name: liveTestCookie, Value: s.token})
		req.Header.Set("Sec-Fetch-Site", site)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}

	for _, refused := range []struct {
		method, path, site string
		want               int
	}{
		{http.MethodGet, "/", "same-origin", http.StatusServiceUnavailable},
		{http.MethodPost, "/", "same-origin", http.StatusServiceUnavailable},
		{http.MethodGet, "/access/.auth/logout", "same-origin", http.StatusServiceUnavailable},
		{http.MethodGet, "/access/.auth/session", "same-origin", http.StatusServiceUnavailable},
		{http.MethodPost, "/access/.auth/logout", "cross-site", http.StatusForbidden},
	} {
		w := send(refused.method, refused.path, refused.site)
		if w.Code != refused.want || cookieCleared(w) || !f.blobStored(t, e, s) {
			t.Errorf("%s %s (%s): %d, cookie cleared %v, stored %v; want %d and the session kept",
				refused.method, refused.path, refused.site, w.Code, cookieCleared(w), f.blobStored(t, e, s), refused.want)
		}
	}

	w := send(http.MethodPost, "/access/.auth/logout", "same-origin")
	if w.Code != http.StatusSeeOther || !cookieCleared(w) || f.blobStored(t, e, s) {
		t.Errorf("sign out: %d, cookie cleared %v, stored %v", w.Code, cookieCleared(w), f.blobStored(t, e, s))
	}
}
