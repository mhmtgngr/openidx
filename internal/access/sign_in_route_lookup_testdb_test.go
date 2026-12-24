package access

import (
	"net/http"
	"net/url"
	"testing"
)

// The session belongs to the route of the callback's host and to its
// organization. When that route cannot be read, the callback makes no session:
// no row, nothing in Redis, no cookie, and an error.
//
// It is driven on the access service's own host, where the only route lookup of
// the callback is the session's.
func TestACallbackWhoseRouteCannotBeReadMakesNoSession(t *testing.T) {
	p := newProxyFlow(t)
	p.issuer.as(p.f.adminA, "admin-a@example.test", "admin")
	p.issuer.inOrg(p.f.orgA)
	rows := func() int {
		return countOf(t, p, `SELECT count(*) FROM proxy_sessions WHERE user_id = $1::uuid`, p.f.adminA)
	}
	blobs := func() int {
		keys, err := p.svc.redis.Client.Keys(p.f.ctx, "proxy_session:*").Result()
		if err != nil {
			t.Fatalf("list the sessions: %v", err)
		}
		return len(keys)
	}

	// Readable: the sign-in makes its session.
	rowsBefore, blobsBefore := rows(), blobs()
	p.signIn(t, p.ownHost, "")
	if rows() != rowsBefore+1 || blobs() != blobsBefore+1 {
		t.Fatalf("a sign-in made %d rows and %d sessions, want one of each", rows()-rowsBefore, blobs()-blobsBefore)
	}

	state := p.startSignIn(t, p.ownHost, url.Values{})
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `ALTER TABLE proxy_routes RENAME COLUMN nosniff_off TO nosniff_off_away`); err != nil {
		t.Fatalf("break the route lookup: %v", err)
	}
	t.Cleanup(func() {
		if _, err := p.f.db.Pool.Exec(p.f.ctx, `ALTER TABLE proxy_routes RENAME COLUMN nosniff_off_away TO nosniff_off`); err != nil {
			t.Errorf("restore proxy_routes: %v", err)
		}
	})
	rowsBefore, blobsBefore = rows(), blobs()
	r := p.get(t, p.ownHost, "/access/.auth/callback?code=code&state="+url.QueryEscape(state), p.preLogin[state], nil)
	if r.status != http.StatusInternalServerError {
		t.Errorf("callback when the route cannot be read: %d %s, want 500", r.status, r.body)
	}
	for _, ck := range r.cookies {
		if ck.Value != "" {
			t.Errorf("the callback set the cookie %s", ck.Name)
		}
	}
	if rows() != rowsBefore || blobs() != blobsBefore {
		t.Errorf("the refused callback left %d rows and %d sessions", rows()-rowsBefore, blobs()-blobsBefore)
	}
}
