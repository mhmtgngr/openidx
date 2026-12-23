package access

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// cookieHeader is the request header of a browser that holds the given
// cookies and sends the extra name, value pairs.
func cookieHeader(cookie string, pairs ...string) http.Header {
	h := http.Header{"Cookie": {cookie}}
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Add(pairs[i], pairs[i+1])
	}
	return h
}

// TestOnlyTheApplicationsOwnOriginWritesWithItsCookie: a write that carries the
// proxy session cookie reaches the application only from the application's own
// origin. A sibling application's page, an opaque origin and a sibling Referer
// are refused before the upstream is reached. Without the cookie, and for a
// read, the check does not apply.
func TestOnlyTheApplicationsOwnOriginWritesWithItsCookie(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")
	ck := signedIn(session)
	ctype := "text/plain"

	// upstreamSaw sends one request and reports the status and body, and how
	// many requests the application received while it was in flight.
	upstreamSaw := func(method, host, path string, h http.Header, up *recordingUpstream) (int, string, int) {
		t.Helper()
		before := up.count()
		resp, body := p.send(t, method, host, path, h, "payload")
		return resp.StatusCode, body, up.count() - before
	}

	// Its own origin: the application receives the write.
	if code, body, got := upstreamSaw(http.MethodPost, r.app, "/transfer",
		cookieHeader(ck, "Origin", "https://"+r.app, "Content-Type", ctype), r.appUp); code != http.StatusOK || body != "upstream-ok" || got != 1 {
		t.Fatalf("POST from its own origin: %d %q, %d requests received; want 200, upstream-ok, 1", code, body, got)
	}
	if m := r.appUp.last(t).Method; m != http.MethodPost {
		t.Errorf("the application received %s, want POST", m)
	}

	// A sibling application's page, with the sibling's origin, cannot write.
	refused := []struct {
		name   string
		method string
		header http.Header
	}{
		{"POST from a sibling origin", http.MethodPost,
			cookieHeader(ck, "Origin", "https://"+r.sibling, "Content-Type", ctype)},
		{"POST from a sibling origin, forwarded host names the sibling", http.MethodPost,
			cookieHeader(ck, "Origin", "https://"+r.sibling, "X-Forwarded-Host", r.sibling, "Content-Type", ctype)},
		{"POST from an opaque origin", http.MethodPost,
			cookieHeader(ck, "Origin", "null", "Content-Type", ctype)},
		{"PUT from a sibling origin", http.MethodPut,
			cookieHeader(ck, "Origin", "https://"+r.sibling, "Content-Type", ctype)},
		{"PATCH from a sibling origin", http.MethodPatch,
			cookieHeader(ck, "Origin", "https://"+r.sibling, "Content-Type", ctype)},
		{"DELETE from a sibling origin", http.MethodDelete,
			cookieHeader(ck, "Origin", "https://"+r.sibling, "Content-Type", ctype)},
		{"POST with no Origin and a sibling Referer", http.MethodPost,
			cookieHeader(ck, "Referer", "https://"+r.sibling+"/x", "Content-Type", ctype)},
	}
	for _, tc := range refused {
		code, body, got := upstreamSaw(tc.method, r.app, "/transfer", tc.header, r.appUp)
		if code != http.StatusForbidden || !strings.Contains(body, "cross-origin request blocked") || got != 0 {
			t.Errorf("%s: %d %q, %d requests received; want 403, refused, 0", tc.name, code, body, got)
		}
	}

	// Its own Referer, with no Origin, is accepted.
	if code, _, got := upstreamSaw(http.MethodPost, r.app, "/transfer",
		cookieHeader(ck, "Referer", "https://"+r.app+"/x", "Content-Type", ctype), r.appUp); code != http.StatusOK || got != 1 {
		t.Errorf("POST with its own Referer: %d, %d requests received; want 200 and 1", code, got)
	}

	// Without the proxy cookie the check is not applied: a route that needs no
	// sign-in takes the write from any origin, as it did before.
	if code, body, got := upstreamSaw(http.MethodPost, r.open, "/submit",
		http.Header{"Origin": {"https://" + r.sibling}, "Content-Type": {ctype}}, r.openUp); code != http.StatusOK || body != "upstream-ok" || got != 1 {
		t.Errorf("POST without the cookie from a sibling origin: %d %q, %d received; want 200 and 1", code, body, got)
	}

	// A read with the cookie is outside this check and is still served.
	if code, _, _ := upstreamSaw(http.MethodGet, r.app, "/payslips",
		cookieHeader(ck, "Origin", "https://"+r.sibling), r.appUp); code != http.StatusOK {
		t.Errorf("GET with the cookie from a sibling origin: %d, want 200", code)
	}
}

// TestTheJustificationFormIsAcceptedFromItsOwnPageOnly: the justification form,
// served on the application's own host, takes its submission when the browser
// sends the application's own origin. A sibling origin and an opaque origin are
// refused, and the application keeps asking until a submission is accepted.
func TestTheJustificationFormIsAcceptedFromItsOwnPageOnly(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	if _, err := p.f.db.Pool.Exec(p.f.ctx, `UPDATE proxy_routes SET require_justification = true WHERE id = $1::uuid`, r.appRoute); err != nil {
		t.Fatalf("require a justification: %v", err)
	}
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")
	ck := signedIn(session)
	tokenRE := regexp.MustCompile(`name="token" value="([0-9a-f]{32})"`)
	page := cookieHeader(ck, "Accept", "text/html")

	// freshToken opens the form and returns the token it carries.
	freshToken := func() string {
		t.Helper()
		resp, body := p.send(t, http.MethodGet, r.app, "/access/.auth/justify?redirect_url=%2Fpayslips", page, "")
		m := tokenRE.FindStringSubmatch(body)
		if resp.StatusCode != http.StatusOK || m == nil {
			t.Fatalf("the form: %d %s", resp.StatusCode, body)
		}
		if rp := resp.Header.Get("Referrer-Policy"); rp != "same-origin" {
			t.Errorf("the form sent Referrer-Policy %q, want same-origin", rp)
		}
		return m[1]
	}
	submit := func(origin, token, reason string) (int, string) {
		t.Helper()
		body := url.Values{"token": {token}, "reason": {reason}, "redirect_url": {"/payslips"}}.Encode()
		h := cookieHeader(ck, "Content-Type", "application/x-www-form-urlencoded", "Accept", "text/html")
		if origin != "" {
			h.Set("Origin", origin)
		}
		resp, b := p.send(t, http.MethodPost, r.app, "/access/.auth/justify", h, body)
		return resp.StatusCode, b
	}
	// stillAsked is true while the application sends this session to the form.
	stillAsked := func() bool {
		t.Helper()
		resp, _ := p.send(t, http.MethodGet, r.app, "/payslips", page, "")
		return resp.StatusCode == http.StatusFound && strings.HasPrefix(resp.Header.Get("Location"), "/access/.auth/justify")
	}
	justified := func() int {
		t.Helper()
		var n int
		if err := p.f.db.Pool.QueryRow(p.f.ctx, `SELECT count(*) FROM unified_audit_events WHERE event_type = $1`, auditAccessJustified).Scan(&n); err != nil {
			t.Fatalf("count justifications: %v", err)
		}
		return n
	}

	if !stillAsked() {
		t.Fatal("the application did not ask for a justification before the form")
	}
	before := r.appUp.count()

	// A form from a sibling origin, and from an opaque origin, is refused and
	// the application still asks.
	for _, origin := range []string{"https://" + r.sibling, "null"} {
		if code, body := submit(origin, freshToken(), "monthly payroll close for October"); code != http.StatusForbidden || !strings.Contains(body, "cross-origin request blocked") {
			t.Errorf("submit from %q: %d %s, want 403", origin, code, body)
		}
		if !stillAsked() {
			t.Errorf("after a submit from %q the application no longer asks", origin)
		}
	}
	if n := justified(); n != 0 {
		t.Errorf("%d justifications recorded after refused submits, want 0", n)
	}
	if got := r.appUp.count() - before; got != 0 {
		t.Errorf("the application received %d requests while it was asking, want 0", got)
	}

	// The application's own origin is accepted: the form redirects, the reason
	// is recorded, and the application opens.
	code, body := submit("https://"+r.app, freshToken(), "monthly payroll close for October")
	if code != http.StatusSeeOther {
		t.Fatalf("submit from its own origin: %d %s, want 303", code, body)
	}
	if n := justified(); n != 1 {
		t.Errorf("%d justifications recorded, want 1", n)
	}
	if stillAsked() {
		t.Error("the application still asks after the reason was accepted")
	}
}
