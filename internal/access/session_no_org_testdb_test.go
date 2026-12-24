package access

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A session that names no organization is not a session of the route: the
// person is sent to sign in again, and nothing reaches the application.
func TestAProxySessionThatNamesNoOrganizationIsNotASessionOfTheRoute(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host, _ := handMadeRoute(t, p, upstream.srv.URL, "noorg", "")
	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)

	// Allowed: the blob sign-in wrote names the route's organization.
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Fatalf("a session of the route's organization: %d %s (upstream %d), want 200", r.status, r.body, upstream.count())
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusOK {
		t.Fatalf("forward-auth with the route's organization: %d %s, want 200", code, body)
	}

	_, value, _ := strings.Cut(cookie, "=")
	value, _, _ = strings.Cut(value, ";")
	key := "proxy_session:" + hashToken(value)
	raw, err := p.svc.redis.Client.Get(context.Background(), key).Bytes()
	if err != nil {
		t.Fatalf("read the session blob: %v", err)
	}
	var blob map[string]interface{}
	if err := json.Unmarshal(raw, &blob); err != nil {
		t.Fatal(err)
	}
	if blob["org_id"] != p.f.orgA {
		t.Fatalf("the blob's org_id = %v, want the route's", blob["org_id"])
	}
	delete(blob, "org_id")
	legacy, err := json.Marshal(blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.svc.redis.Client.Set(context.Background(), key, legacy, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}

	// Refused: a navigation is sent to sign in, an XHR is answered 401, and
	// forward-auth does not admit it.
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusFound {
		t.Errorf("navigation with no organization: %d %s, want the redirect to sign in", r.status, r.body)
	}
	xhr := http.Header{"Accept": {"application/json"}, "Sec-Fetch-Mode": {"cors"}}
	if r := p.get(t, host, "/", cookie, xhr); r.status != http.StatusUnauthorized {
		t.Errorf("XHR with no organization: %d %s, want 401", r.status, r.body)
	}
	if code, body := p.forwardAuth(t, host, cookie); code == http.StatusOK {
		t.Errorf("forward-auth with no organization: %d %s, want the sign-in redirect", code, body)
	}
	if n := upstream.count(); n != 1 {
		t.Errorf("the application was reached %d times, want 1", n)
	}

	// The justification form reads the session the same way.
	p.f.liveExec(t, `UPDATE proxy_routes SET require_justification = true, justification_ttl_minutes = 30 WHERE host = $1`, host)
	const form = "/access/.auth/justify?redirect_url=%2F"
	if r := p.get(t, host, form, cookie, nil); r.status != http.StatusFound {
		t.Errorf("the justification form with no organization: %d %s, want the redirect to sign in", r.status, r.body)
	}
	if err := p.svc.redis.Client.Set(context.Background(), key, raw, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	if r := p.get(t, host, form, cookie, nil); r.status != http.StatusOK {
		t.Errorf("the justification form with the route's organization: %d %s, want the form", r.status, r.body)
	}
}
