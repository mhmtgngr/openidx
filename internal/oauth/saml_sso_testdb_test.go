package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/identity"
)

// SP-initiated sign-on through the real routes: what an AuthnRequest has to
// pass, that the person goes through the sign-in rules every application gets,
// and what the service provider is told when they do not.

const samlTestPassword = "Corr3ct-Horse-Battery!"

// withPassword adds the sign-in page's endpoint and gives the user a password.
func (h *samlIdPHarness) withPassword(temporary bool) {
	h.t.Helper()
	h.svc.identityService = identity.NewService(h.db, h.svc.redis, &config.Config{}, zap.NewNop())
	h.router.POST("/oauth/login", h.svc.handleLogin)
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: samlTestOrg})
	if err := h.svc.identityService.SetPassword(identity.ContextWithActorID(ctx, "admin"),
		h.userID, samlTestPassword, temporary); err != nil {
		h.t.Fatalf("set password: %v", err)
	}
	// Setting a password ends the sessions there were.
	h.sessionID = h.signIn(h.token, "pwd")
}

// signInAt posts the password for the login_session a redirect to the sign-in
// page names, and returns what /oauth/login answered.
func (b *samlBrowser) signInAt(w *httptest.ResponseRecorder) (int, map[string]interface{}) {
	b.h.t.Helper()
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil || loc.Path != "/login" || loc.Query().Get("login_session") == "" {
		b.h.t.Fatalf("expected the sign-in page, got %d %q: %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	raw, _ := json.Marshal(map[string]string{
		"username": b.h.email, "password": samlTestPassword, "login_session": loc.Query().Get("login_session")})
	req := httptest.NewRequest(http.MethodPost, "/oauth/login", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	b.h.router.ServeHTTP(rec, req)
	for _, c := range rec.Result().Cookies() {
		b.cookies[c.Name] = c.Value
	}
	out := map[string]interface{}{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

type samlRequestOptions struct {
	id, attrs, inner, relay string
	issued                  time.Time
}

func (h *samlIdPHarness) authnRequest(sp samlTestSP, o samlRequestOptions) string {
	if o.id == "" {
		o.id = "_" + uuid.NewString()
	}
	if o.issued.IsZero() {
		o.issued = time.Now()
	}
	msg := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="` + o.id + `" Version="2.0" IssueInstant="` + o.issued.UTC().Format(time.RFC3339) + `"` + o.attrs + `>` +
		`<saml:Issuer>` + sp.entityID + `</saml:Issuer>` + o.inner + `</samlp:AuthnRequest>`
	return "/saml/idp/sso?" + redirectQuery(h.t, "SAMLRequest", msg, o.relay, nil)
}

func requestedContext(comparison string, classes ...string) string {
	x := `<samlp:RequestedAuthnContext`
	if comparison != "" {
		x += ` Comparison="` + comparison + `"`
	}
	x += `>`
	for _, c := range classes {
		x += `<saml:AuthnContextClassRef>` + c + `</saml:AuthnContextClassRef>`
	}
	return x + `</samlp:RequestedAuthnContext>`
}

// statusOf reads a Response that carries a refusal: signed, no assertion.
func (h *samlIdPHarness) statusOf(w *httptest.ResponseRecorder, sp samlTestSP) (top, detail string) {
	h.t.Helper()
	action, doc, _ := autoPost(h.t, w)
	root := doc.Root()
	if action != sp.acs {
		h.t.Fatalf("a status went to %q, want the registered ACS %q", action, sp.acs)
	}
	if findAssertionElement(root) != nil || root.FindElement("./EncryptedAssertion") != nil {
		h.t.Fatal("a refusal carries an assertion")
	}
	if err := verifyEnvelopedRootSignature(root, h.idp.cert, false); err != nil {
		h.t.Fatalf("the status Response is not signed: %v", err)
	}
	if root.SelectAttrValue("InResponseTo", "") == "" {
		h.t.Fatal("the status does not say what it answers")
	}
	code := root.FindElement("./Status/StatusCode")
	if code == nil {
		h.t.Fatal("no StatusCode")
	}
	sub := code.FindElement("./StatusCode")
	if sub == nil {
		h.t.Fatal("no second-level StatusCode")
	}
	return code.SelectAttrValue("Value", ""), sub.SelectAttrValue("Value", "")
}

func contextClass(doc *etree.Document) string {
	el := doc.Root().FindElement(".//AuthnContextClassRef")
	if el == nil {
		return ""
	}
	return el.Text()
}

func (h *samlIdPHarness) exec(stmt string, args ...interface{}) {
	h.t.Helper()
	if _, err := h.db.Pool.Exec(context.Background(), stmt, args...); err != nil {
		h.t.Fatalf("%s: %v", stmt, err)
	}
}

func TestSAMLSPInitiatedSignOnGoesThroughTheSignInPage(t *testing.T) {
	h := newSAMLIdPHarness(t)
	h.withPassword(false)
	sp := h.registerSP("browser", nil)
	relay := `https://browser.sp.example.test/app?a=1&b="><script>x</script>`

	b := h.browser(false)
	login := b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{id: "_q1", relay: relay}), nil))
	code, body := b.signInAt(login)
	next, _ := body["redirect_url"].(string)
	if code != http.StatusOK || !strings.HasPrefix(next, samlTestIssuer+"/saml/idp/sso/resume?") {
		t.Fatalf("sign-in answered %d %v", code, body)
	}
	resume, err := url.Parse(next)
	if err != nil {
		t.Fatal(err)
	}

	// Another browser holding the same address gets nothing, and does not use
	// it up.
	other := h.browser(false).request(http.MethodGet, resume.RequestURI(), nil)
	if other.Code != http.StatusBadRequest || strings.Contains(other.Body.String(), "SAMLResponse") {
		t.Fatalf("another browser was answered: %d %s", other.Code, other.Body.String())
	}

	w := b.request(http.MethodGet, resume.RequestURI(), nil)
	action, doc, gotRelay := autoPost(t, w)
	if action != sp.acs || gotRelay != relay {
		t.Fatalf("posted to %q with RelayState %q", action, gotRelay)
	}
	if strings.Contains(w.Body.String(), "<script>x") {
		t.Fatal("RelayState reached the page unescaped")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'sha256-") {
		t.Fatalf("the page does not admit its own script: %q", csp)
	}
	if got := doc.Root().SelectAttrValue("InResponseTo", ""); got != "_q1" {
		t.Fatalf("InResponseTo = %q", got)
	}
	if got := doc.Root().FindElement(".//SubjectConfirmationData").SelectAttrValue("InResponseTo", ""); got != "_q1" {
		t.Fatalf("SubjectConfirmationData InResponseTo = %q", got)
	}
	if got := contextClass(doc); got != samlClassPPT {
		t.Fatalf("AuthnContextClassRef = %q", got)
	}

	// Once: the same address again answers nothing.
	again := b.request(http.MethodGet, resume.RequestURI(), nil)
	if again.Code != http.StatusBadRequest || strings.Contains(again.Body.String(), "SAMLResponse") {
		t.Fatalf("the resume address worked twice: %d", again.Code)
	}

	// The sign-in made a browser session: the next request is answered from it.
	_, doc, _ = autoPost(t, b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{id: "_q2"}), nil)))
	if doc.Root().SelectAttrValue("InResponseTo", "") != "_q2" {
		t.Fatal("an existing session was not answered directly")
	}
}

func TestSAMLResumeNeedsItsOwnCode(t *testing.T) {
	h := newSAMLIdPHarness(t)
	h.withPassword(false)
	sp := h.registerSP("codes", nil)

	start := func() (*samlBrowser, *url.URL) {
		b := h.browser(false)
		login := b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil))
		_, body := b.signInAt(login)
		next, _ := body["redirect_url"].(string)
		u, err := url.Parse(next)
		if err != nil || u.Query().Get("code") == "" {
			t.Fatalf("no code: %v", body)
		}
		return b, u
	}
	b1, first := start()
	_, second := start()
	for name, code := range map[string]string{
		"another request's code": second.Query().Get("code"),
		"a made-up code":         GenerateRandomToken(32),
		"no code":                "",
	} {
		b := b1
		if name != "another request's code" {
			b, first = start()
		}
		q := first.Query()
		q.Set("code", code)
		w := b.request(http.MethodGet, "/saml/idp/sso/resume?"+q.Encode(), nil)
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "SAMLResponse") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}
}

func TestSAMLSignOnAppliesTheApplicationsRules(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("assigned", nil)
	var appID, protocol string
	if err := h.db.Pool.QueryRow(context.Background(), `
		SELECT a.id::text, a.protocol FROM applications a JOIN saml_service_providers p
		    ON a.client_id = 'saml:' || p.id::text AND a.org_id = p.org_id
		 WHERE p.entity_id = $1`, sp.entityID).Scan(&appID, &protocol); err != nil || protocol != "saml" {
		t.Fatalf("no application for the service provider: %q %v", protocol, err)
	}
	signOn := func() *httptest.ResponseRecorder {
		return h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true)
	}

	h.exec("UPDATE applications SET require_assignment = true WHERE id = $1", appID)
	// Assignment binds as it does for every application: with
	// ACCESS_ASSIGNMENT_ENFORCE.
	if _, doc, _ := autoPost(t, signOn()); findAssertionElement(doc.Root()) == nil {
		t.Fatal("refused with assignment enforcement off")
	}
	h.svc.config.AccessAssignmentEnforce = true
	if top, detail := h.statusOf(signOn(), sp); top != samlStatusResponder || detail != samlStatusRequestDenied {
		t.Fatalf("an unassigned person: %s %s", top, detail)
	}
	// IdP-initiated has no request to answer: a page, no Response.
	w := h.do(http.MethodGet, "/saml/idp/sso/unsolicited?sp_entity_id="+url.QueryEscape(sp.entityID), nil, true)
	if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Fatalf("an unassigned person, IdP-initiated: %d %s", w.Code, w.Body.String())
	}
	h.exec("INSERT INTO user_application_assignments (application_id, user_id, org_id) VALUES ($1, $2, $3)",
		appID, h.userID, samlTestOrg)
	if _, doc, _ := autoPost(t, signOn()); findAssertionElement(doc.Root()) == nil {
		t.Fatal("an assigned person was refused")
	}

	h.exec("UPDATE applications SET enabled = false WHERE id = $1", appID)
	if _, detail := h.statusOf(signOn(), sp); detail != samlStatusRequestDenied {
		t.Fatalf("a disabled application: %s", detail)
	}
	// A deleted application takes its rules with it: nothing is answered, and
	// an update of the provider does not bring a rule-less one back.
	h.exec("DELETE FROM applications WHERE id = $1", appID)
	if _, detail := h.statusOf(signOn(), sp); detail != samlStatusRequestDenied {
		t.Fatalf("a deleted application: %s", detail)
	}
}

func TestSAMLSignOnSessionThatEndedIsNotAnswered(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("killed", nil)
	autoPost(t, h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true))

	for name, end := range map[string]string{
		"revoked session":  "UPDATE sessions SET revoked = true WHERE id = $1",
		"expired session":  "UPDATE sessions SET revoked = false, expires_at = NOW() - interval '1 minute' WHERE id = $1",
		"disabled account": "UPDATE users SET enabled = false WHERE id = (SELECT user_id FROM sessions WHERE id = $1)",
	} {
		h.exec(end, h.sessionID)
		w := h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true)
		loc, _ := url.Parse(w.Header().Get("Location"))
		if w.Code != http.StatusFound || loc == nil || loc.Path != "/login" || strings.Contains(w.Body.String(), "SAMLResponse") {
			t.Errorf("%s: %d %q %s", name, w.Code, w.Header().Get("Location"), w.Body.String())
		}
	}
}

// What was true when the person signed in is checked again when the answer is
// made: a session ended or a provider switched off in between answers nothing.
func TestSAMLSignOnIsCheckedAgainAtTheAnswer(t *testing.T) {
	h := newSAMLIdPHarness(t)
	h.withPassword(false)
	sp := h.registerSP("late", nil)
	for name, tc := range map[string]struct{ attrs, change, undo, detail string }{
		"nothing changed":       {},
		"session revoked":       {change: "UPDATE sessions SET revoked = true WHERE user_id = $1", detail: samlStatusAuthnFailed},
		"account disabled":      {change: "UPDATE users SET enabled = false WHERE id = $1", undo: "UPDATE users SET enabled = true WHERE id = $1", detail: samlStatusAuthnFailed},
		"ForceAuthn, old login": {attrs: ` ForceAuthn="true"`, change: "UPDATE sessions SET started_at = NOW() - interval '1 hour' WHERE user_id = $1", detail: samlStatusAuthnFailed},
		"application disabled": {
			change: "UPDATE applications SET enabled = false WHERE protocol = 'saml' AND org_id = (SELECT org_id FROM users WHERE id = $1)",
			undo:   "UPDATE applications SET enabled = true WHERE protocol = 'saml' AND org_id = (SELECT org_id FROM users WHERE id = $1)",
			detail: samlStatusRequestDenied,
		},
	} {
		b := h.browser(false)
		login := b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{attrs: tc.attrs}), nil))
		_, body := b.signInAt(login)
		next, _ := body["redirect_url"].(string)
		u, err := url.Parse(next)
		if err != nil || next == "" {
			t.Fatalf("%s: sign-in answered %v", name, body)
		}
		if tc.change != "" {
			h.exec(tc.change, h.userID)
		}
		w := b.request(http.MethodGet, u.RequestURI(), nil)
		if tc.undo != "" {
			h.exec(tc.undo, h.userID)
		}
		if tc.detail == "" {
			if _, doc, _ := autoPost(t, w); findAssertionElement(doc.Root()) == nil {
				t.Errorf("%s: no assertion", name)
			}
			continue
		}
		if _, detail := h.statusOf(w, sp); detail != tc.detail {
			t.Errorf("%s: %s, want %s", name, detail, tc.detail)
		}
	}
}

func TestSAMLSignOnAsksForConsent(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("consent", nil)
	h.exec(`INSERT INTO application_sso_settings (application_id, require_consent, org_id)
	        SELECT id, true, org_id FROM applications WHERE protocol = 'saml' AND name = $1`, "consent")
	w := h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true)
	if loc := w.Header().Get("Location"); w.Code != http.StatusFound || !strings.Contains(loc, "/login?") || !strings.Contains(loc, "resume=1") {
		t.Fatalf("consent was not asked for: %d %q", w.Code, loc)
	}
	w = h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{attrs: ` IsPassive="true"`}), nil, true)
	if _, detail := h.statusOf(w, sp); detail != samlStatusNoPassive {
		t.Fatalf("IsPassive without consent: %s", detail)
	}
	ctx := orgctx.With(context.Background(), orgctx.Org{ID: samlTestOrg})
	var clientID string
	if err := h.db.Pool.QueryRow(ctx, "SELECT client_id FROM applications WHERE protocol = 'saml' AND name = $1", "consent").Scan(&clientID); err != nil {
		t.Fatal(err)
	}
	if err := h.svc.recordConsent(ctx, clientID, h.userID, "openid profile email"); err != nil {
		t.Fatal(err)
	}
	if _, doc, _ := autoPost(t, h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true)); findAssertionElement(doc.Root()) == nil {
		t.Fatal("no assertion after consent")
	}
}

func TestSAMLWaitingSignOnsOfOneBrowserAreBounded(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("many", nil)
	b := h.browser(false)
	b.cookies["unrelated"] = "kept"
	waiting := func() (n int) {
		for name := range b.cookies {
			if strings.HasPrefix(name, samlBrowserCookiePrefix) {
				n++
			}
		}
		return n
	}
	for i := 0; i < samlMaxBrowserCookies; i++ {
		b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil))
	}
	if n := waiting(); n != samlMaxBrowserCookies {
		t.Fatalf("%d sign-ons are waiting, want %d", n, samlMaxBrowserCookies)
	}
	w := b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil))
	if n := waiting(); n != 1 || b.cookies["unrelated"] != "kept" || w.Code != http.StatusFound {
		t.Fatalf("%d sign-ons are waiting after one too many (%d), want 1", n, w.Code)
	}
}

func TestSAMLForceAuthnAndIsPassive(t *testing.T) {
	h := newSAMLIdPHarness(t)
	h.withPassword(false)
	sp := h.registerSP("prompt", nil)

	t.Run("IsPassive with a session is answered", func(t *testing.T) {
		w := h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{attrs: ` IsPassive="true"`}), nil, true)
		if _, doc, _ := autoPost(t, w); findAssertionElement(doc.Root()) == nil {
			t.Fatal("no assertion")
		}
	})
	t.Run("IsPassive without one is NoPassive", func(t *testing.T) {
		w := h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{attrs: ` IsPassive="true"`}), nil, false)
		if top, detail := h.statusOf(w, sp); top != samlStatusResponder || detail != samlStatusNoPassive {
			t.Fatalf("%s %s", top, detail)
		}
	})
	t.Run("a refusal is the one answer", func(t *testing.T) {
		b := h.browser(false)
		first := b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{attrs: ` IsPassive="true"`}), nil)
		loc, err := url.Parse(first.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		h.statusOf(b.follow(b.request(http.MethodGet, loc.RequestURI(), nil)), sp)
		again := b.request(http.MethodGet, loc.RequestURI(), nil)
		if again.Code != http.StatusBadRequest || strings.Contains(again.Body.String(), "SAMLResponse") {
			t.Fatalf("answered twice: %d", again.Code)
		}
	})
	t.Run("IsPassive with ForceAuthn is NoPassive", func(t *testing.T) {
		w := h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{attrs: ` IsPassive="true" ForceAuthn="true"`}), nil, true)
		if _, detail := h.statusOf(w, sp); detail != samlStatusNoPassive {
			t.Fatal(detail)
		}
	})
	t.Run("ForceAuthn signs the person in again", func(t *testing.T) {
		b := h.browser(true)
		login := b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{attrs: ` ForceAuthn="true"`}), nil))
		_, body := b.signInAt(login)
		next, _ := body["redirect_url"].(string)
		u, err := url.Parse(next)
		if err != nil {
			t.Fatal(err)
		}
		_, doc, _ := autoPost(t, b.request(http.MethodGet, u.RequestURI(), nil))
		if findAssertionElement(doc.Root()) == nil {
			t.Fatal("no assertion")
		}
	})
}

func TestSAMLRequestedAuthnContext(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("context", nil)
	ask := func(inner string) *httptest.ResponseRecorder {
		return h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{inner: inner}), nil, true)
	}

	for name, tc := range map[string]struct{ inner, want string }{
		"a password class":        {requestedContext("", samlClassPPT), samlClassPPT},
		"the class that is named": {requestedContext("exact", samlClassPassword), samlClassPassword},
		"one of several":          {requestedContext("", samlClassMFA, samlClassPPT), samlClassPPT},
	} {
		_, doc, _ := autoPost(t, ask(tc.inner))
		if got := contextClass(doc); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	for name, inner := range map[string]string{
		"a class that cannot be proved": requestedContext("", "urn:oasis:names:tc:SAML:2.0:ac:classes:X509"),
		"better than":                   requestedContext("better", samlClassPPT),
		"maximum":                       requestedContext("maximum", samlClassPPT),
	} {
		if _, detail := h.statusOf(ask(inner), sp); detail != samlStatusNoAuthnContext {
			t.Errorf("%s: %s", name, detail)
		}
	}

	many := make([]string, samlMaxContextClasses+1)
	for i := range many {
		many[i] = samlClassPPT
	}
	for name, inner := range map[string]string{
		"no class named": `<samlp:RequestedAuthnContext><saml:AuthnContextDeclRef>urn:x</saml:AuthnContextDeclRef></samlp:RequestedAuthnContext>`,
		"too many":       requestedContext("", many...),
		"over-long":      requestedContext("", samlClassPPT, strings.Repeat("a", samlMaxRequestID+1)),
	} {
		w := ask(inner)
		if _, detail := h.statusOf(w, sp); detail != samlStatusNoAuthnContext {
			t.Errorf("%s: %s", name, detail)
		}
		if len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: the request was kept", name)
		}
	}

	// A second factor is asked for: a password session is not enough, and
	// this person has none to give.
	if _, detail := h.statusOf(ask(requestedContext("", samlClassMFA)), sp); detail != samlStatusNoAuthnContext {
		t.Fatalf("a password-only session was answered for a second factor: %s", detail)
	}
	h.exec("UPDATE sessions SET auth_methods = '{pwd,mfa}' WHERE id = $1", h.sessionID)
	_, doc, _ := autoPost(t, ask(requestedContext("", samlClassMFA)))
	if got := contextClass(doc); got != samlClassMFA {
		t.Fatalf("%q", got)
	}
}

func TestSAMLAuthnRequestRefusals(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("refusals", nil)
	get := func(target string) *httptest.ResponseRecorder { return h.do(http.MethodGet, target, nil, true) }
	req := func(o samlRequestOptions) *httptest.ResponseRecorder { return get(h.authnRequest(sp, o)) }
	raw := func(msg string) *httptest.ResponseRecorder {
		return h.do(http.MethodPost, "/saml/idp/sso", samlPostForm("SAMLRequest", msg, ""), true)
	}
	plain := func() string { return authnRequestXML("_"+uuid.NewString(), sp.entityID, sp.acs) }

	// A request is used once.
	once := h.authnRequest(sp, samlRequestOptions{id: "_once"})
	autoPost(t, get(once))

	for name, w := range map[string]*httptest.ResponseRecorder{
		"replayed":               get(once),
		"the same ID again":      req(samlRequestOptions{id: "_once"}),
		"expired":                req(samlRequestOptions{issued: time.Now().Add(-30 * time.Minute)}),
		"from the future":        req(samlRequestOptions{issued: time.Now().Add(30 * time.Minute)}),
		"wrong Destination":      req(samlRequestOptions{attrs: ` Destination="https://other.example.test/saml/idp/sso"`}),
		"past NotOnOrAfter":      req(samlRequestOptions{inner: `<saml:Conditions NotOnOrAfter="2001-01-01T00:00:00Z"/>`}),
		"over-long RelayState":   req(samlRequestOptions{relay: strings.Repeat("a", samlMaxRelayState+1)}),
		"control in RelayState":  req(samlRequestOptions{relay: "a\r\nb"}),
		"over-long Issuer":       raw(authnRequestXML("_"+uuid.NewString(), "https://"+strings.Repeat("a", samlMaxEntityID), sp.acs)),
		"over-long message":      raw(plain() + strings.Repeat(" ", maxSAMLMessage)),
		"over-long ID":           req(samlRequestOptions{id: "_" + strings.Repeat("a", samlMaxRequestID)}),
		"a DTD":                  raw(`<!DOCTYPE x [<!ENTITY y "z">]>` + plain()),
		"two elements":           raw(plain() + plain()),
		"not an AuthnRequest":    raw(logoutRequestXML("_l", sp.entityID, "", time.Now(), "", "a@example.test", "")),
		"not SAML's namespace":   raw(strings.ReplaceAll(plain(), "SAML:2.0:protocol", "SAML:1.1:protocol")),
		"escaped second request": get(h.authnRequest(sp, samlRequestOptions{}) + "&%53AMLRequest=x&Signature=x&SigAlg=" + url.QueryEscape(samlRedirectSigAlg)),
	} {
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "SAMLResponse") {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
	}

	// Answerable refusals, to the registered address only.
	for name, tc := range map[string]struct {
		o      samlRequestOptions
		detail string
	}{
		"another response binding": {samlRequestOptions{attrs: ` ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact"`}, samlStatusUnsupportedBinding},
		"a named subject":          {samlRequestOptions{inner: `<saml:Subject><saml:NameID>a@example.test</saml:NameID></saml:Subject>`}, samlStatusRequestUnsupported},
		"an unknown NameID format": {samlRequestOptions{inner: `<samlp:NameIDPolicy Format="urn:x"/>`}, samlStatusInvalidNameIDPolicy},
	} {
		if _, detail := h.statusOf(req(tc.o), sp); detail != tc.detail {
			t.Errorf("%s: %s, want %s", name, detail, tc.detail)
		}
	}

	// Another organization's provider is unknown here.
	var otherOrg string
	if err := h.db.Pool.QueryRow(context.Background(), `
		INSERT INTO organizations (name, slug) VALUES ('Other', 'saml-other') RETURNING id::text`).Scan(&otherOrg); err != nil {
		t.Fatal(err)
	}
	foreign := samlTestSP{entityID: "https://foreign.sp.example.test", acs: "https://foreign.sp.example.test/acs"}
	if _, err := h.svc.createSAMLServiceProvider(orgctx.With(context.Background(), orgctx.Org{ID: otherOrg}),
		&CreateSAMLServiceProviderRequest{Name: "foreign", EntityID: foreign.entityID, ACSURL: foreign.acs}); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"SP-initiated":  h.authnRequest(foreign, samlRequestOptions{}),
		"IdP-initiated": "/saml/idp/sso/unsolicited?sp_entity_id=" + url.QueryEscape(foreign.entityID),
	} {
		if w := get(target); w.Code < 400 || strings.Contains(w.Body.String(), "SAMLResponse") {
			t.Errorf("another organization's provider, %s: %d %s", name, w.Code, w.Body.String())
		}
	}

	// A browser is shown a page, escaped, that no script runs on.
	r := httptest.NewRequest(http.MethodGet, h.authnRequest(sp, samlRequestOptions{id: "_once"}), nil)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", "tr")
	w := httptest.NewRecorder()
	h.router.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `lang="tr"`) ||
		strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src") {
		t.Fatalf("error page: %d %q %s", w.Code, w.Header().Get("Content-Security-Policy"), w.Body.String())
	}

	h.svc.config = &config.Config{}
	if w := req(samlRequestOptions{}); w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "SAMLResponse") {
		t.Fatalf("with SAML_IDP_ENABLED off: %d %s", w.Code, w.Body.String())
	}
}

func TestSAMLLogoutEndsTheSignInBehindTheAssertion(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("logout", nil)
	other := h.registerSP("logout-other", nil)
	_, doc, _ := autoPost(t, h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true))
	index := doc.Root().FindElement(".//AuthnStatement").SelectAttrValue("SessionIndex", "")
	live := func() bool {
		var revoked bool
		if err := h.db.Pool.QueryRow(context.Background(),
			"SELECT COALESCE(revoked, false) FROM sessions WHERE id = $1", h.sessionID).Scan(&revoked); err != nil {
			t.Fatal(err)
		}
		return !revoked
	}
	logout := func(from samlTestSP) *httptest.ResponseRecorder {
		msg := logoutRequestXML("_"+uuid.NewString(), from.entityID, samlTestIssuer+"/saml/idp/slo", time.Now(), "", h.email, index)
		return h.do(http.MethodGet, "/saml/idp/slo?"+redirectQuery(t, "SAMLRequest", msg, "", from.key.priv), nil, false)
	}
	// A provider the person never signed in to cannot end their sign-in.
	logout(other)
	if !live() {
		t.Fatal("a provider with no SAML session ended the sign-in")
	}
	if w := logout(sp); w.Code != http.StatusFound || live() {
		t.Fatalf("logout: %d, session live %v", w.Code, live())
	}
}

func TestSAMLIdPInitiatedLogoutOfTheBrowserSession(t *testing.T) {
	h := newSAMLIdPHarness(t)
	sp := h.registerSP("idp-logout", nil)
	autoPost(t, h.do(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil, true))
	revoked := func() (r bool) {
		if err := h.db.Pool.QueryRow(context.Background(),
			"SELECT COALESCE(revoked, false) FROM sessions WHERE id = $1", h.sessionID).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	send := func(method, site string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/saml/idp/slo", nil)
		r.AddCookie(&http.Cookie{Name: h.svc.ssoCookieName(), Value: h.token})
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		w := httptest.NewRecorder()
		h.router.ServeHTTP(w, r)
		return w
	}
	if w := send(http.MethodGet, "cross-site"); w.Code != http.StatusOK || revoked() || !strings.Contains(w.Body.String(), "<form") {
		t.Fatalf("a link must only ask: %d %s", w.Code, w.Body.String())
	}
	if w := send(http.MethodPost, "cross-site"); w.Code != http.StatusForbidden || revoked() {
		t.Fatalf("another site's POST: %d", w.Code)
	}
	if w := send(http.MethodPost, "same-origin"); w.Code != http.StatusOK || !revoked() {
		t.Fatalf("the confirmation: %d %s", w.Code, w.Body.String())
	}
}

// The handler reads parameter names decoded, so the signature check must too:
// an escaped spelling is a second copy of the parameter, not another one.
func TestRedirectSignatureRefusesAnEscapedSecondParameter(t *testing.T) {
	key := newSAMLTestKey(t, "sp")
	q := redirectQuery(t, "SAMLRequest", "<x/>", "rs", key.priv)
	if err := verifyRedirectBindingSignature(q, "SAMLRequest", key.cert, false); err != nil {
		t.Fatalf("a good signature was refused: %v", err)
	}
	for _, extra := range []string{"%53AMLRequest=evil", "Relay%53tate=evil"} {
		if err := verifyRedirectBindingSignature(extra+"&"+q, "SAMLRequest", key.cert, false); err == nil {
			t.Errorf("%s in front of a signed query verified", extra)
		}
	}
}

func TestSAMLSignOnStopsAtATemporaryPassword(t *testing.T) {
	h := newSAMLIdPHarness(t)
	h.withPassword(true)
	sp := h.registerSP("temporary", nil)
	b := h.browser(false)
	login := b.follow(b.request(http.MethodGet, h.authnRequest(sp, samlRequestOptions{}), nil))
	code, body := b.signInAt(login)
	if code != http.StatusOK || body["password_change_required"] != true || body["redirect_url"] != nil {
		t.Fatalf("a temporary password finished the sign-on: %d %v", code, body)
	}
}
