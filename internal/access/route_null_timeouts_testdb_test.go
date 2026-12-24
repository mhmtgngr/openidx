package access

import (
	"encoding/json"
	"net/http"
	"testing"
)

// The timeout columns have a default and allow NULL. A row holding NULL is
// still the host's route, and reads as the default.
func TestARouteWithNoTimeoutValueIsStillServed(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host, route := handMadeRoute(t, p, upstream.srv.URL, "nulltimeouts", "")
	p.f.liveExec(t, `UPDATE proxy_routes SET idle_timeout = NULL, absolute_timeout = NULL WHERE id = $1::uuid`, route)

	cookie := p.proxyCookieAs(t, p.f.userA, "user-a@example.test", host)
	if r := p.get(t, host, "/", cookie, nil); r.status != http.StatusOK || upstream.count() != 1 {
		t.Fatalf("a signed-in request: %d %s (upstream %d), want 200", r.status, r.body, upstream.count())
	}
	if code, body := p.forwardAuth(t, host, cookie); code != http.StatusOK {
		t.Errorf("forward-auth: %d %s, want 200", code, body)
	}
	// Refused without a session, as before.
	if r := p.get(t, host, "/", "", nil); r.status != http.StatusFound {
		t.Errorf("no session: %d %s, want the redirect to sign in", r.status, r.body)
	}

	admin := p.asAdmin(t, p.f.adminA, p.f.orgA, "")
	resp, body := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/routes/"+route, admin, "")
	var one ProxyRoute
	if err := json.Unmarshal([]byte(body), &one); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("get route: %d %s %v", resp.StatusCode, body, err)
	}
	if one.IdleTimeout != 900 || one.AbsoluteTimeout != 43200 {
		t.Errorf("timeouts = %d/%d, want the defaults 900/43200", one.IdleTimeout, one.AbsoluteTimeout)
	}
	resp, body = p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/routes?limit=100", admin, "")
	var list struct {
		Routes []ProxyRoute `json:"routes"`
	}
	if err := json.Unmarshal([]byte(body), &list); err != nil {
		t.Fatalf("list: %d %v %s", resp.StatusCode, err, body)
	}
	found := false
	for _, r := range list.Routes {
		found = found || r.ID == route
	}
	if !found {
		t.Errorf("the route is missing from the list")
	}
}
