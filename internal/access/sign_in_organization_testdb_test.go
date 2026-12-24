package access

import (
	"net/http"
	"net/url"
	"testing"
)

// The roles a proxy session carries are the token's, and they hold in the
// organization the token names. A person of another organization is given no
// session on a route: a role of the same name would satisfy its rules.
func TestAPersonOfAnotherOrganizationGetsNoSessionOnARoute(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, routeID := p.routeOfOrg(t, p.f.orgB, "other-org", up.srv.URL)
	sessions := func() (n int) {
		t.Helper()
		if err := p.f.db.Pool.QueryRow(p.f.ctx,
			`SELECT count(*) FROM proxy_sessions WHERE route_id = $1::uuid AND user_id = ANY($2::uuid[])`,
			routeID, []string{p.f.adminA, p.f.adminB}).Scan(&n); err != nil {
			t.Fatalf("count sessions: %v", err)
		}
		return n
	}
	before := sessions() // the fixture seeds none for these two on a new route

	for name, org := range map[string]string{"another organization's": p.f.orgA, "a token naming no organization's": ""} {
		p.issuer.as(p.f.adminA, "admin-a@example.test", "admin")
		p.issuer.inOrg(org)
		state := p.startSignIn(t, host, url.Values{})
		callback := "/access/.auth/callback?code=code&state=" + url.QueryEscape(state)
		r := p.get(t, host, callback, p.preLogin[state], nil)
		if r.status != http.StatusForbidden {
			t.Errorf("%s callback: %d %s, want 403", name, r.status, r.body)
		}
		for _, ck := range r.cookies {
			if ck.Value != "" {
				t.Errorf("%s callback set the cookie %s", name, ck.Name)
			}
		}
		if again := p.get(t, host, callback, p.preLogin[state], nil); again.status != http.StatusBadRequest {
			t.Errorf("%s callback again: %d, want the state spent", name, again.status)
		}
	}
	if n := sessions(); n != before {
		t.Errorf("refused sign-ins left %d session rows", n-before)
	}
	var records int
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `SELECT count(*) FROM unified_audit_events
		WHERE event_type = 'proxy_access_denied' AND route_id = $1::uuid AND org_id = $2::uuid
		  AND details->>'reason' = 'other_organization'`, routeID, p.f.orgB).Scan(&records); err != nil || records != 2 {
		t.Errorf("refusals on record in the route's organization: %d (%v), want 2", records, err)
	}

	p.issuer.as(p.f.adminB, "admin-b@example.test", "admin")
	p.issuer.inOrg(p.f.orgB)
	cookie, _ := p.signIn(t, host, "")
	var org string
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `SELECT org_id::text FROM proxy_sessions
		WHERE session_token = $1`, hashToken(cookie.Value)).Scan(&org); err != nil || org != p.f.orgB {
		t.Errorf("the route organization's person: session in %q (%v), want %q", org, err, p.f.orgB)
	}
}
