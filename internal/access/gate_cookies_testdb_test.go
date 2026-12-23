package access

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The gate's cookies (design slice 5). On TLS they carry the __Host- prefix,
// which a browser accepts only from the host itself, over TLS, for the whole
// path and with no Domain, so a page on a sibling host cannot plant one. The
// names are written out here: they are what a browser and an operator see.
const (
	hostSessionName  = "__Host-_openidx_proxy_session"
	plainSessionName = "_openidx_proxy_session"
	hostLoginName    = "__Host-_openidx_proxy_login"
	plainLoginName   = "_openidx_proxy_login"
)

func cookieNamed(cookies []*http.Cookie, name string) *http.Cookie {
	for _, ck := range cookies {
		if ck.Name == name && ck.Value != "" {
			return ck
		}
	}
	return nil
}

// With TLS the session cookie is written under the prefixed name and only that
// name is read: the same token under the old name signs nobody in.
func TestGateReadsOnlyThePrefixedSessionCookieOnTLS(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")

	if session.Name != hostSessionName || !session.Secure || session.Path != "/" || session.Domain != "" {
		t.Fatalf("the callback set %q Secure=%v Path=%q Domain=%q, want %q, Secure, / and no Domain",
			session.Name, session.Secure, session.Path, session.Domain, hostSessionName)
	}
	if got := p.get(t, r.app, "/payslips", hostSessionName+"="+session.Value, nil); got.status != http.StatusOK || got.body != "upstream-ok" {
		t.Fatalf("the prefixed cookie: %d %q, want the application's answer", got.status, got.body)
	}
	if sent := r.appUp.last(t).Header.Get("Cookie"); strings.Contains(sent, "openidx") {
		t.Errorf("the application was sent the gate's cookie: %q", sent)
	}

	before := r.appUp.count()
	got := p.get(t, r.app, "/payslips", plainSessionName+"="+session.Value, nil)
	if got.status != http.StatusFound || r.appUp.count() != before {
		t.Errorf("the same token under the unprefixed name: %d, upstream %d->%d; want 302 to sign in and nothing forwarded",
			got.status, before, r.appUp.count())
	}
	if got := p.get(t, r.app, "/access/.auth/session", plainSessionName+"="+session.Value, nil); got.status != http.StatusUnauthorized {
		t.Errorf("session info with the unprefixed name: %d %s, want 401", got.status, got.body)
	}
}

// Without TLS (development) the cookies keep their unprefixed names, since a
// browser accepts no __Host- cookie there, and sign-in still completes.
func TestGateKeepsTheUnprefixedNamesWithoutTLS(t *testing.T) {
	p := newProxyFlowWith(t, false)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")

	if session.Name != plainSessionName || session.Secure {
		t.Fatalf("plain HTTP: the callback set %q Secure=%v, want %q without Secure", session.Name, session.Secure, plainSessionName)
	}
	if got := p.get(t, r.app, "/payslips", plainSessionName+"="+session.Value, nil); got.status != http.StatusOK {
		t.Fatalf("plain HTTP with the session cookie: %d %s", got.status, got.body)
	}
	if got := p.get(t, r.app, "/payslips", hostSessionName+"="+session.Value, nil); got.status != http.StatusFound {
		t.Errorf("plain HTTP read the prefixed name: %d %s, want 302", got.status, got.body)
	}

	// The same install reached over TLS at the edge reads the prefixed name only.
	tls := http.Header{"X-Forwarded-Proto": {"https"}}
	if got := p.get(t, r.app, "/payslips", plainSessionName+"="+session.Value, tls); got.status != http.StatusFound {
		t.Errorf("over TLS the unprefixed name was read: %d %s, want 302", got.status, got.body)
	}
}

// No cookie of the gate's reaches an application, whichever form its name has;
// the application's own cookies do, on a route and through forward-auth.
func TestNoGateCookieReachesTheApplication(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")
	gate := []string{plainSessionName, hostLoginName, plainLoginName, "openidx_sso", "__Host-openidx_sso"}
	header := "theme=dark"
	for _, name := range gate {
		header += "; " + name + "=secret"
	}
	header += "; " + hostSessionName + "=" + session.Value + "; app_openidx_note=1"
	const want = "theme=dark; app_openidx_note=1"

	if got := p.get(t, r.app, "/payslips", header, nil); got.status != http.StatusOK {
		t.Fatalf("the request: %d %s", got.status, got.body)
	}
	if sent := r.appUp.last(t).Header.Get("Cookie"); sent != want {
		t.Errorf("the application received Cookie %q, want %q", sent, want)
	}

	resp, body := p.send(t, http.MethodGet, proxyFlowDomain, "/api/v1/access/auth/decide", http.Header{
		"Cookie": {header}, "X-Forwarded-Host": {r.app}, "X-Forwarded-Uri": {"/payslips"},
		"Authorization": {"Bearer " + p.issuer.bearer(t, p.f.userA, p.f.orgA, "staff")},
	}, "")
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cookie") != want {
		t.Errorf("forward-auth answered %d %s with Cookie %q, want 200 and %q", resp.StatusCode, body, resp.Header.Get("Cookie"), want)
	}
}

// startInBrowser starts a sign-in on host with the cookies the browser holds
// and returns the state and the pre-login cookie the gate set.
func (p *proxyFlow) startInBrowser(t *testing.T, host, held string) (state string, login *http.Cookie) {
	t.Helper()
	r := p.get(t, host, "/access/.auth/login?redirect_url=%2F", held, nil)
	u, err := url.Parse(r.location)
	if r.status != http.StatusFound || err != nil || u.Query().Get("state") == "" {
		t.Fatalf("login: %d %q", r.status, r.location)
	}
	login = cookieNamed(r.cookies, hostLoginName)
	if login == nil {
		t.Fatalf("login set no %s cookie: %v", hostLoginName, r.cookies)
	}
	return u.Query().Get("state"), login
}

func (p *proxyFlow) callbackWith(t *testing.T, host, state, cookie string) flowResponse {
	t.Helper()
	return p.get(t, host, "/access/.auth/callback?code=code-"+state+"&state="+url.QueryEscape(state), cookie, nil)
}

// A sign-in completes only in the browser that started it. A link to the
// callback of somebody else's sign-in would otherwise sign the person who
// follows it in as whoever sent it.
func TestSignInCompletesOnlyInTheBrowserThatStartedIt(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")

	state, login := p.startInBrowser(t, r.app, "")
	if !login.Secure || !login.HttpOnly || login.Path != "/" || login.Domain != "" ||
		login.SameSite != http.SameSiteLaxMode || login.MaxAge <= 0 || login.MaxAge > 600 {
		t.Errorf("pre-login cookie %+v, want Secure, HttpOnly, Lax, host-only, Path=/ and ten minutes at most", login)
	}
	_, another := p.startInBrowser(t, r.app, "")
	for name, held := range map[string]string{
		"no cookie":            "",
		"another browser's":    signedIn(another),
		"under the plain name": plainLoginName + "=" + login.Value,
	} {
		got := p.callbackWith(t, r.app, state, held)
		if got.status != http.StatusBadRequest || len(got.cookies) != 0 {
			t.Errorf("callback with %s: %d %s, cookies %v; want 400 and no cookie", name, got.status, got.body, got.cookies)
		}
	}
	// The refusals left the state for the browser that owns it.
	got := p.callbackWith(t, r.app, state, signedIn(login))
	if got.status != http.StatusFound || cookieNamed(got.cookies, hostSessionName) == nil {
		t.Fatalf("callback in the starting browser: %d %s", got.status, got.body)
	}
	// And it is spent.
	if again := p.callbackWith(t, r.app, state, signedIn(login)); again.status != http.StatusBadRequest {
		t.Errorf("the state answered twice: %d", again.status)
	}

	// Two tabs of one browser sign in at once and both complete.
	first, held := p.startInBrowser(t, r.app, "")
	second, kept := p.startInBrowser(t, r.app, signedIn(held))
	for _, state := range []string{first, second} {
		if got := p.callbackWith(t, r.app, state, signedIn(kept)); got.status != http.StatusFound {
			t.Errorf("one of two concurrent sign-ins: %d %s", got.status, got.body)
		}
	}
}

// Signing out is a POST from the application's own origin. Anything a page
// elsewhere can make a browser send is refused and the session stays.
func TestSignOutAcceptsOnlyASameOriginPost(t *testing.T) {
	p := newProxyFlow(t)
	r := p.credentialRoutes(t)
	p.issuer.as(p.f.userA, "user-a@example.test", "staff")
	session, _ := p.signIn(t, r.app, "/")
	const path = "/access/.auth/logout"
	sessionStatus := func(ck *http.Cookie) int {
		return p.get(t, r.app, "/access/.auth/session", signedIn(ck), nil).status
	}

	resp, _ := p.send(t, http.MethodGet, r.app, path, http.Header{"Cookie": {signedIn(session)}}, "")
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodPost {
		t.Errorf("GET logout: %d Allow %q, want 405 Allow: POST", resp.StatusCode, resp.Header.Get("Allow"))
	}
	for name, header := range map[string]http.Header{
		"cross-site":          {"Sec-Fetch-Site": {"cross-site"}, "Origin": {"https://evil.example.test"}},
		"same-site":           {"Sec-Fetch-Site": {"same-site"}, "Origin": {"https://" + r.sibling}},
		"none":                {"Sec-Fetch-Site": {"none"}},
		"no headers":          {},
		"a sibling's Origin":  {"Origin": {"https://" + r.sibling}},
		"a plain-HTTP Origin": {"Origin": {"http://" + r.app}},
		"another port":        {"Origin": {"https://" + r.app + ":8443"}},
		"an opaque Origin":    {"Origin": {"null"}},
		"a sibling's Referer": {"Referer": {"https://" + r.sibling + "/x"}},
	} {
		header.Set("Cookie", signedIn(session))
		resp, _ := p.send(t, http.MethodPost, r.app, path, header, "")
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("POST logout, %s: %d, want 403", name, resp.StatusCode)
		}
	}
	if got := sessionStatus(session); got != http.StatusOK {
		t.Fatalf("the session did not survive the refused sign-outs: %d", got)
	}

	for name, header := range map[string]http.Header{
		"same-origin":        {"Sec-Fetch-Site": {"same-origin"}, "Origin": {"https://" + r.app}},
		"own Origin":         {"Origin": {"https://" + r.app}},
		"own Origin and 443": {"Origin": {"https://" + r.app + ":443"}},
		"own Referer":        {"Referer": {"https://" + r.app + "/account"}},
	} {
		ck, _ := p.signIn(t, r.app, "/")
		header.Set("Cookie", signedIn(ck))
		resp, body := p.send(t, http.MethodPost, r.app, path+"?redirect_url=%2Fbye", header, "")
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/bye" {
			t.Errorf("POST logout, %s: %d %s to %q, want 303 to /bye", name, resp.StatusCode, body, resp.Header.Get("Location"))
		}
		if cleared := resp.Header.Get("Set-Cookie"); !strings.HasPrefix(cleared, hostSessionName+"=;") {
			t.Errorf("POST logout, %s: Set-Cookie %q, want the prefixed cookie cleared", name, cleared)
		}
		if got := sessionStatus(ck); got != http.StatusUnauthorized {
			t.Errorf("POST logout, %s: the session still answers %d", name, got)
		}
	}
}
