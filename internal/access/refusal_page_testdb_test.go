package access

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/revocation"
)

// Every refusal the proxy writes for a signed-in person is a page to a
// navigation and the same JSON as before to everything else, and neither reaches
// the application.

type refusalFlow struct {
	p  *proxyFlow
	up *recordingUpstream
}

func newRefusalFlow(t *testing.T) refusalFlow {
	t.Helper()
	return refusalFlow{p: newProxyFlow(t), up: newRecordingUpstream(t)}
}

// route publishes a host that needs a session, with set applied to its row, and
// signs user A in on it.
func (r refusalFlow) route(t *testing.T, name, set string, args ...any) (host, id, cookie string) {
	t.Helper()
	host, id = r.p.appHostRoute(t, name, r.up.srv.URL, true)
	if set != "" {
		if _, err := r.p.f.db.Pool.Exec(r.p.f.ctx, `UPDATE proxy_routes SET `+set+` WHERE id = $1::uuid`,
			append([]any{id}, args...)...); err != nil {
			t.Fatalf("set up route %s: %v", name, err)
		}
	}
	r.p.issuer.as(r.p.f.userA, "user-a@example.test", "staff")
	session, _ := r.p.signIn(t, host, "/")
	return host, id, signedIn(session)
}

// refused asks path both ways and checks the page and the JSON.
func (r refusalFlow) refused(t *testing.T, host, cookie, path string, status int, sentence, json string) {
	t.Helper()
	before := r.up.count()
	resp, body := r.p.send(t, http.MethodGet, host, path, cookieHeader(cookie,
		"Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-Site", "none"), "")
	if resp.StatusCode != status || resp.Header.Get("Content-Type") != "text/html; charset=utf-8" ||
		!strings.Contains(body, sentence) || strings.Contains(body, "upstream-ok") {
		t.Errorf("navigation: %d %q %s, want the %d page saying %q", resp.StatusCode, resp.Header.Get("Content-Type"), body, status, sentence)
	}
	for _, header := range [][]string{
		{"Accept", "application/json"},
		{"Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Sec-Fetch-Site", "same-origin", "Accept", "text/html"},
	} {
		resp, body = r.p.send(t, http.MethodGet, host, path, cookieHeader(cookie, header...), "")
		if resp.StatusCode != status || body != json || resp.Header.Get("Content-Type") != "application/json; charset=utf-8" {
			t.Errorf("%v: %d %q, want %d %q", header, resp.StatusCode, body, status, json)
		}
	}
	if r.up.count() != before {
		t.Error("a refused request reached the application")
	}
}

func TestAPersonsBrowserGetsAPageForTheRouteRefusals(t *testing.T) {
	r := newRefusalFlow(t)
	const noAccess = "Your access to this application was refused by its access rules."

	t.Run("roles", func(t *testing.T) {
		host, _, ck := r.route(t, "roles", `allowed_roles = '["payroll-admin"]'::jsonb`)
		r.refused(t, host, ck, "/", http.StatusForbidden, noAccess, `{"error":"insufficient permissions"}`)
	})
	t.Run("groups", func(t *testing.T) {
		host, _, ck := r.route(t, "groups", `allowed_groups = '["payroll"]'::jsonb`)
		r.refused(t, host, ck, "/", http.StatusForbidden, noAccess, `{"error":"insufficient permissions"}`)
	})
	t.Run("device trust", func(t *testing.T) {
		host, _, ck := r.route(t, "device", `require_device_trust = true`)
		// A trusted device would change the answer, and the page says as much
		// as the X-Step-Up-Required header does.
		r.refused(t, host, ck, "/", http.StatusForbidden, "This application asks for further verification",
			`{"error":"access denied: device is not trusted"}`)
	})
	t.Run("inline policy", func(t *testing.T) {
		host, _, ck := r.route(t, "inline", `inline_policy = 'user.role == "nobody"'`)
		r.refused(t, host, ck, "/", http.StatusForbidden, noAccess, `{"error":"access denied: inline policy denied"}`)
	})
	t.Run("governance policy unreachable", func(t *testing.T) {
		host, _, ck := r.route(t, "governance", `policy_ids = '["p1"]'::jsonb`)
		r.refused(t, host, ck, "/", http.StatusForbidden, "Your access could not be checked",
			`{"error":"policy evaluation failed"}`)
	})
	t.Run("justification", func(t *testing.T) {
		host, _, ck := r.route(t, "justify", `require_justification = true`)
		// A navigation is sent to the form, as before.
		resp, _ := r.p.send(t, http.MethodGet, host, "/", cookieHeader(ck, "Sec-Fetch-Mode", "navigate"), "")
		if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), justifyPath) {
			t.Errorf("navigation: %d %q, want the form", resp.StatusCode, resp.Header.Get("Location"))
		}
		// A fetch that asks for HTML is not one.
		resp, body := r.p.send(t, http.MethodGet, host, "/", cookieHeader(ck,
			"Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Sec-Fetch-Site", "same-origin", "Accept", "text/html"), "")
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"justification_required"`) {
			t.Errorf("a fetch that accepts HTML: %d %q, want 403 justification_required", resp.StatusCode, body)
		}
	})
}

func TestAPersonsBrowserGetsAPageWhenNotAssigned(t *testing.T) {
	r := newRefusalFlow(t)
	r.p.svc.config.AccessAssignmentEnforce = true

	t.Run("no application", func(t *testing.T) {
		host, _, ck := r.route(t, "noapp", `requires_application = true`)
		r.refused(t, host, ck, "/", http.StatusForbidden, "This application has no access rule",
			`{"code":"no_application","error":"this application has no access rule; ask an administrator"}`)
	})
	t.Run("not assigned", func(t *testing.T) {
		host, id, ck := r.route(t, "unassigned", `requires_application = true`)
		if _, err := r.p.f.db.Pool.Exec(r.p.f.ctx, `INSERT INTO applications (org_id, client_id, name, type, route_id)
			VALUES ($1::uuid, $2, 'Payroll', 'web', $3::uuid)`, r.p.f.orgA, "refusal-"+r.p.f.suffix, id); err != nil {
			t.Fatalf("seed application: %v", err)
		}
		r.refused(t, host, ck, "/", http.StatusForbidden, "You are not assigned to this application.",
			`{"error":"not assigned to this application"}`)
	})
}

func TestAPersonsBrowserGetsAPageWhenTheBarrierRefuses(t *testing.T) {
	r := newRefusalFlow(t)
	r.p.svc.config.AccessRequestBarrier = barrierEnforce
	host, _, ck := r.route(t, "barrier", "")
	form := []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document",
		"Origin", "https://other.example.test", "Content-Type", "application/x-www-form-urlencoded"}
	resp, body := r.p.send(t, http.MethodPost, host, "/transfer", cookieHeader(ck, form...), "a=1")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "This request came from another site") {
		t.Errorf("a cross-site form: %d %s, want the page", resp.StatusCode, body)
	}
	resp, body = r.p.send(t, http.MethodPost, host, "/transfer", cookieHeader(ck,
		"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "cors", "Origin", "https://other.example.test"), "a=1")
	if resp.StatusCode != http.StatusForbidden || body != `{"error":"cross-application request blocked"}` {
		t.Errorf("a cross-site fetch: %d %s, want the JSON", resp.StatusCode, body)
	}
	if r.up.count() != 0 {
		t.Error("a refused request reached the application")
	}

	// The page's own sign-out form is admitted by the barrier and signs out.
	resp, body = r.p.send(t, http.MethodPost, host, "/access/.auth/logout", cookieHeader(ck,
		"Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document",
		"Origin", "https://"+host, "Content-Type", "application/x-www-form-urlencoded"), "")
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("the page's sign-out: %d %s, want 303", resp.StatusCode, body)
	}
}

func TestAPersonsBrowserGetsAPageWhenAccessHasEnded(t *testing.T) {
	r := newRefusalFlow(t)
	end := func(t *testing.T) {
		t.Helper()
		if err := revocation.RevokeUserTokens(context.Background(), r.p.svc.redis.RevocationDB(), r.p.f.userA); err != nil {
			t.Fatalf("write the revocation mark: %v", err)
		}
		time.Sleep(2 * time.Millisecond)
	}
	const ended = "Your access has ended"
	navigate := []string{"Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-Site", "none"}
	fetch := []string{"Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Sec-Fetch-Site", "same-origin", "Accept", "text/html"}

	for name, header := range map[string][]string{"a navigation": navigate, "a fetch": fetch} {
		t.Run(name, func(t *testing.T) {
			host, _, ck := r.route(t, "ended-"+header[1], "")
			end(t)
			before := r.up.count()
			// The first request finds the session cut; the second, carrying the
			// same cookie, finds the session gone.
			for _, when := range []string{"cut", "dead"} {
				resp, body := r.p.send(t, http.MethodGet, host, "/reports?x=1", cookieHeader(ck, header...), "")
				if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("Set-Cookie"), "Max-Age=0") {
					t.Errorf("%s: %d, want 401 clearing the cookie", when, resp.StatusCode)
				}
				if header[1] == "navigate" {
					if !strings.Contains(body, ended) ||
						!strings.Contains(body, `href="/access/.auth/login?redirect_url=%2Freports%3Fx%3D1"`) {
						t.Errorf("%s: %s, want the page with the link back", when, body)
					}
				} else if body != `{"error":"access revoked"}` {
					t.Errorf("%s: %q, want the JSON", when, body)
				}
			}
			if r.up.count() != before {
				t.Error("an ended session reached the application")
			}
		})
	}
}

// The page's "Sign out" button ends where it was pressed. A browser applies the
// page's form-action 'self' to every redirect that follows a form, and sign-in
// leaves the application's origin, so the answer is a page and not a redirect.
func TestSigningOutFromARefusalPageStaysOnThePagesOrigin(t *testing.T) {
	r := newRefusalFlow(t)
	host, _, ck := r.route(t, "signout", `allowed_roles = '["payroll-admin"]'::jsonb`)
	navigate := []string{"Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document"}
	_, page := r.p.send(t, http.MethodGet, host, "/", cookieHeader(ck, navigate...), "")
	found := regexp.MustCompile(`<form method="post" action="([^"]+)">`).FindStringSubmatch(page)
	if found == nil {
		t.Fatalf("the refusal page has no sign-out form: %s", page)
	}
	form := append([]string{"Sec-Fetch-Site", "same-origin", "Origin", "https://" + host,
		"Content-Type", "application/x-www-form-urlencoded", "Accept-Language", "tr"}, navigate...)

	// Another origin's form is still refused.
	resp, body := r.p.send(t, http.MethodPost, host, found[1], cookieHeader(ck,
		"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "navigate", "Origin", "https://other.example.test"), "")
	if resp.StatusCode != http.StatusForbidden || strings.Contains(body, "<html") {
		t.Errorf("a cross-site sign-out: %d %s, want the 403", resp.StatusCode, body)
	}

	resp, body = r.p.send(t, http.MethodPost, host, found[1], cookieHeader(ck, form...), "")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" ||
		resp.Header.Get("Content-Type") != "text/html; charset=utf-8" || resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("Content-Security-Policy") != refusalPageCSP {
		t.Fatalf("the page's sign-out: %d %v %s, want a page and no redirect", resp.StatusCode, resp.Header, body)
	}
	for _, want := range []string{`<html lang="tr">`, "Bu uygulamadaki oturumunuzu kapattınız.",
		"aynı hesapla", `href="/access/.auth/login?redirect_url=%2F"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the signed-out page lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, "<form") || !strings.Contains(resp.Header.Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("the signed-out page: %q %s", resp.Header.Get("Set-Cookie"), body)
	}
	resp, _ = r.p.send(t, http.MethodGet, host, "/", cookieHeader(ck, navigate...), "")
	if resp.StatusCode != http.StatusFound {
		t.Errorf("the session after the sign-out: %d, want a redirect to sign in", resp.StatusCode)
	}

	// A route bound to an identity provider signs in through it again.
	host, id, ck := r.route(t, "signout-idp", "")
	idp := r.p.seedIDP(t, r.p.f.orgA)
	if _, err := r.p.f.db.Pool.Exec(r.p.f.ctx, `UPDATE proxy_routes SET idp_id = $2::uuid WHERE id = $1::uuid`, id, idp); err != nil {
		t.Fatalf("bind the route to a provider: %v", err)
	}
	form[3] = "https://" + host
	_, body = r.p.send(t, http.MethodPost, host, found[1], cookieHeader(ck, form...), "")
	if !strings.Contains(body, `href="/access/.auth/login?redirect_url=%2F&amp;idp=`+idp+`"`) {
		t.Errorf("the sign-in link does not name the route's provider: %s", body)
	}
	if r.up.count() != 0 {
		t.Error("a refused or signed-out request reached the application")
	}
}

// Forward-auth is the edge's question, not a page load on an application's host:
// it keeps its JSON whatever the person's browser sent, and its justification
// gate reads a navigation as the proxy does.
func TestForwardAuthKeepsItsJSONForABrowser(t *testing.T) {
	r := newRefusalFlow(t)
	decide := func(host, cookie string, header ...string) (*http.Response, string) {
		t.Helper()
		h := cookieHeader(cookie, append([]string{
			"Authorization", "Bearer " + r.p.issuer.bearer(t, r.p.f.operatorA, r.p.f.orgA, "staff"),
			"X-Forwarded-Host", host, "X-Forwarded-Uri", "/", "X-Forwarded-Method", "GET",
		}, header...)...)
		return r.p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide", h, "")
	}

	host, _, ck := r.route(t, "decide-roles", `allowed_roles = '["payroll-admin"]'::jsonb`)
	resp, body := decide(host, ck, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document", "Sec-Fetch-Site", "none")
	if resp.StatusCode != http.StatusForbidden || body != `{"error":"insufficient permissions"}` {
		t.Errorf("a navigation behind forward-auth: %d %q, want the JSON", resp.StatusCode, body)
	}

	host, _, ck = r.route(t, "decide-justify", `require_justification = true`)
	resp, body = decide(host, ck, "Sec-Fetch-Mode", "navigate", "Sec-Fetch-Dest", "document")
	if resp.StatusCode != http.StatusFound {
		t.Errorf("a navigation on a route that asks why: %d %q, want the form", resp.StatusCode, body)
	}
	resp, body = decide(host, ck, "Sec-Fetch-Mode", "cors", "Sec-Fetch-Dest", "empty", "Accept", "text/html")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, `"justification_required"`) {
		t.Errorf("a fetch that accepts HTML: %d %q, want 403 justification_required", resp.StatusCode, body)
	}
}
