package access

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// routeOfOrg seeds an application-host route owned by org.
func (p *proxyFlow) routeOfOrg(t *testing.T, org, name, up string) (host, id string) {
	t.Helper()
	host = p.routeHost(name)
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, $3, $4, true) RETURNING id::text`,
		org, name+"-"+p.f.suffix, "https://"+host, up).Scan(&id); err != nil {
		t.Fatalf("seed route: %v", err)
	}
	return host, id
}

func (p *proxyFlow) namedIDP(t *testing.T, org, name string) string {
	t.Helper()
	var id string
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `
		INSERT INTO identity_providers (name, provider_type, issuer_url, client_id, client_secret, scopes, enabled, org_id)
		VALUES ($1, 'oidc', $2, 'proxy-client', 'proxy-secret', '["openid"]', true, $3::uuid)
		RETURNING id::text`, name+"-"+p.f.suffix, p.issuer.srv.URL, org).Scan(&id); err != nil {
		t.Fatalf("seed identity provider: %v", err)
	}
	return id
}

// Every /access/.auth/* path on an application host runs in the organization
// that owns the host's route, whatever X-Org-Slug says. The tenant resolver
// used to choose it: the client's header, or the default organization.
func TestTheSignInPathsOfAnApplicationHostRunInTheRoutesOrganization(t *testing.T) {
	p := newProxyFlow(t)
	up := newRecordingUpstream(t)
	host, routeID := p.routeOfOrg(t, p.f.orgB, "auth-org", up.srv.URL)
	idpA := p.namedIDP(t, p.f.orgA, "idp-of-a")
	idpB := p.namedIDP(t, p.f.orgB, "idp-of-b")
	slugA := http.Header{"X-Org-Slug": {"default"}}

	for _, header := range []http.Header{nil, slugA} {
		if r := p.get(t, host, "/access/.auth/login?idp="+url.QueryEscape(idpB), "", header); r.status != http.StatusFound {
			t.Errorf("login with the route organization's provider (header %v): %d %s", header, r.status, r.body)
		}
		if r := p.get(t, host, "/access/.auth/login?idp="+url.QueryEscape(idpA), "", header); r.status != http.StatusBadRequest {
			t.Errorf("login with another organization's provider (header %v): %d, want 400", header, r.status)
		}
		r := p.get(t, host, "/access/.auth/idps", "", header)
		if r.status != http.StatusOK || !strings.Contains(r.body, idpB) || strings.Contains(r.body, idpA) {
			t.Errorf("idps (header %v): %d %s, want only the route organization's provider", header, r.status, r.body)
		}
	}

	// The justification record is filed in the route's organization.
	p.exec(t, `UPDATE proxy_routes SET require_justification = true, justification_ttl_minutes = 30 WHERE id = $1::uuid`, routeID)
	p.issuer.as(p.f.adminB, "admin-b@example.test")
	p.issuer.inOrg(p.f.orgB)
	cookie, _ := p.signIn(t, host, "")
	form := p.get(t, host, "/access/.auth/justify?redirect_url=%2Fx", signedIn(cookie), slugA)
	m := regexp.MustCompile(`name="token" value="([0-9a-f]{32})"`).FindStringSubmatch(form.body)
	if form.status != http.StatusOK || m == nil {
		t.Fatalf("justify form: %d %s", form.status, form.body)
	}
	resp, body := p.send(t, http.MethodPost, host, "/access/.auth/justify", http.Header{
		"Cookie": {signedIn(cookie)}, "Sec-Fetch-Site": {"same-origin"}, "X-Org-Slug": {"default"},
		"Content-Type": {"application/x-www-form-urlencoded"},
	}, url.Values{"token": {m[1]}, "reason": {"monthly close for the finance team"}, "redirect_url": {"/x"}}.Encode())
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("justify submit: %d %s", resp.StatusCode, body)
	}
	var org string
	if err := p.f.db.Pool.QueryRow(p.f.ctx, `SELECT org_id::text FROM unified_audit_events
		WHERE event_type = $1 AND route_id = $2::uuid`, auditAccessJustified, routeID).Scan(&org); err != nil || org != p.f.orgB {
		t.Errorf("justification filed in %q (%v), want the route's organization %q", org, err, p.f.orgB)
	}
}

// With the default-organization fallback off, the route names the organization,
// so sign-in works on an application host. OpenIDX's own host is unchanged:
// nothing names an organization there.
func TestSigningInOnAnApplicationHostNeedsNoDefaultOrganizationFallback(t *testing.T) {
	p := newProxyFlowFallback(t, true, false)
	up := newRecordingUpstream(t)
	host, _ := p.routeOfOrg(t, p.f.orgB, "no-fallback", up.srv.URL)
	p.issuer.as(p.f.adminB, "admin-b@example.test")
	p.issuer.inOrg(p.f.orgB)

	cookie, _ := p.signIn(t, host, "")
	if r := p.get(t, host, "/access/.auth/session", signedIn(cookie), nil); r.status != http.StatusOK {
		t.Errorf("session: %d %s", r.status, r.body)
	}
	resp, body := p.send(t, http.MethodPost, host, "/access/.auth/logout",
		http.Header{"Cookie": {signedIn(cookie)}, "Sec-Fetch-Site": {"same-origin"}}, "")
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("logout: %d %s", resp.StatusCode, body)
	}

	for _, own := range []string{p.ownHost, "unknown.example.test"} {
		r := p.get(t, own, "/access/.auth/login", "", http.Header{})
		if r.status != http.StatusBadRequest || !strings.Contains(r.body, "no organization could be resolved") {
			t.Errorf("login on %s with the fallback off: %d %s, want the resolver's 400", own, r.status, r.body)
		}
	}
	// A named organization still counts where no route does.
	if r := p.get(t, p.ownHost, "/access/.auth/login", "", http.Header{"X-Org-Slug": {"tenant-" + p.f.suffix}}); r.status != http.StatusFound {
		t.Errorf("login on the access service's own host with X-Org-Slug: %d %s", r.status, r.body)
	}
}

// A host whose route cannot be read is answered by nothing on the sign-in
// paths either: the service would run them in an organization it guessed.
func TestASignInPathWhoseRouteCannotBeReadIsRefused(t *testing.T) {
	p := newProxyFlow(t)
	host, _ := p.routeOfOrg(t, p.f.orgB, "unreadable", "http://upstream.internal")
	if r := p.get(t, host, "/access/.auth/session", "", nil); r.status != http.StatusUnauthorized {
		t.Errorf("session with a readable route: %d %s, want 401", r.status, r.body)
	}
	broken := p.f.connectAsAppRole(t)
	broken.Pool.Close()
	p.svc.db = broken
	if r := p.get(t, host, "/access/.auth/session", "", nil); r.status != http.StatusServiceUnavailable {
		t.Errorf("session when the route cannot be read: %d %s, want 503", r.status, r.body)
	}
}
