package access

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// EVERY VENDOR WEB SESSION IS RECORDED, AND ITS SPONSOR CAN END IT (#975).
//
// Through the service as a browser meets it, with a real sign-in, on the
// migrated schema: an external (vendor) user's proxied requests are journaled
// without their query and an employee's are not; the sponsor and an
// administrator of the organization see the session and nobody else does;
// ending it refuses the next request on every application host and cuts the
// open WebSocket; and a request that cannot be journaled is not sent.

type vendorWebFixture struct {
	t                          *testing.T
	p                          *proxyFlow
	lp                         *liveProxy
	up                         *liveUpstream
	vendor, sponsor, login     string
	vendorCookie, secondCookie string
	employeeCookie             string
	hostOne, hostTwo           string
}

func newVendorWebFixture(t *testing.T) *vendorWebFixture {
	t.Helper()
	p := newProxyFlow(t)
	f := p.f
	v := &vendorWebFixture{t: t, p: p, up: newLiveUpstream(t)}
	v.lp = &liveProxy{t: t, f: f, srv: p.srv, upstream: v.up}
	v.sponsor = f.superA
	supplier := f.oneValue(t, `INSERT INTO vendor_organizations (org_id, name) VALUES ($1::uuid, $2) RETURNING id::text`,
		f.orgA, "Acme "+f.suffix)
	v.vendor = f.oneValue(t, `
		INSERT INTO users (org_id, username, email, enabled, user_type, vendor_org_id, sponsor_user_id, account_expires_at)
		VALUES ($1::uuid, $2, $3, true, 'external', $4::uuid, $5::uuid, NOW() + interval '30 days') RETURNING id::text`,
		f.orgA, "vendor-"+f.suffix, "vendor-"+f.suffix+"@supplier.example.test", supplier, v.sponsor)
	v.login = uuid.NewString()
	f.liveExec(t, `INSERT INTO sessions (id, user_id, client_id, org_id, started_at, expires_at)
		VALUES ($1, $2::uuid, 'access-proxy', $3::uuid, NOW(), NOW() + interval '1 hour')`, v.login, v.vendor, f.orgA)

	v.hostOne, v.hostTwo = "one-"+f.suffix+".example.test", "two-"+f.suffix+".example.test"
	f.seedProxyRoute(t, f.orgA, v.hostOne, v.up.srv.URL)
	f.seedProxyRoute(t, f.orgA, v.hostTwo, v.up.srv.URL)

	p.issuer.as(f.userA, "employee@example.test")
	ck, _ := p.signIn(t, v.hostOne, "")
	v.employeeCookie = ck.Value
	p.issuer.as(v.vendor, "vendor@supplier.example.test")
	p.issuer.sub["sid"] = v.login
	ck, _ = p.signIn(t, v.hostOne, "")
	v.vendorCookie = ck.Value
	ck, _ = p.signIn(t, v.hostTwo, "")
	v.secondCookie = ck.Value
	return v
}

// get asks host for path with a session cookie and answers the status.
func (v *vendorWebFixture) get(host, cookie, path string) int {
	v.t.Helper()
	resp, err := v.lp.request(host, cookie, path)
	if err != nil {
		v.t.Fatalf("GET %s%s: %v", host, path, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// api calls the access service's own API as user, in the organization slug
// names (the default one when empty).
func (v *vendorWebFixture) api(method, path, user, org, slug string, roles ...string) (int, map[string]interface{}) {
	v.t.Helper()
	req, _ := http.NewRequest(method, v.p.srv.URL+"/api/v1/access"+path, strings.NewReader("{}"))
	req.Host = v.p.ownHost
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+v.p.issuer.bearer(v.t, user, org, roles...))
	if slug != "" {
		req.Header.Set("X-Org-Slug", slug)
	}
	resp, err := v.p.client.Do(req)
	if err != nil {
		v.t.Fatal(err)
	}
	defer resp.Body.Close()
	body := map[string]interface{}{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func listedSessions(body map[string]interface{}) []map[string]interface{} {
	out := []map[string]interface{}{}
	list, _ := body["sessions"].([]interface{})
	for _, s := range list {
		if m, ok := s.(map[string]interface{}); ok {
			out = append(out, m)
		}
	}
	return out
}

func (v *vendorWebFixture) count(sql string, args ...interface{}) string {
	v.t.Helper()
	return v.p.f.oneValue(v.t, sql, args...)
}

func TestAVendorsWebSessionIsJournaledSeenByItsSponsorAndEnded(t *testing.T) {
	v := newVendorWebFixture(t)
	f := v.p.f

	// The sponsor is told once per sign-in, not once per application.
	if n := v.count(`SELECT count(*)::text FROM notifications WHERE user_id = $1::uuid AND metadata->>'kind' = 'web_session_started'`, v.sponsor); n != "1" {
		t.Errorf("the sponsor holds %s notifications of the web session, want 1", n)
	}
	if n := v.count(`SELECT count(*)::text FROM vendor_web_sessions WHERE sponsor_notified_at IS NOT NULL AND user_id = $1::uuid`, v.vendor); n != "1" {
		t.Errorf("%s sessions stamped as notified, want 1", n)
	}

	for _, req := range []struct{ cookie, path string }{
		{v.vendorCookie, "/reports/q3?token=QUERYSECRET&x=1"},
		{v.vendorCookie, "/a%3Fb?k=QUERYSECRET"},
		{v.employeeCookie, "/employee-page?token=QUERYSECRET"},
	} {
		if code := v.get(v.hostOne, req.cookie, req.path); code != http.StatusOK {
			t.Fatalf("GET %s: %d", req.path, code)
		}
	}
	journal := func() string {
		return v.count(`SELECT COALESCE(string_agg(method || ' ' || path || ' ' || COALESCE(status::text, '-'), ',' ORDER BY seq), '')
			FROM vendor_web_requests WHERE org_id = $1::uuid`, f.orgA)
	}
	if got, want := journal(), "GET /reports/q3 200,GET /a%3Fb 200"; got != want {
		t.Errorf("the journal reads %q, want %q", got, want)
	}
	if n := v.count(`SELECT count(*)::text FROM vendor_web_requests r WHERE r::text LIKE '%QUERYSECRET%'`); n != "0" {
		t.Errorf("a query string reached the journal in %s rows", n)
	}
	if n := v.count(`SELECT count(*)::text FROM vendor_web_sessions WHERE user_id = $1::uuid`, f.userA); n != "0" {
		t.Errorf("an employee has %s journaled sessions, want none", n)
	}

	// A WebSocket is one request, recorded while it is open.
	ws := v.lp.websocket(v.hostOne, v.vendorCookie, true)
	other := v.lp.websocket(v.hostOne, v.employeeCookie, true)
	ws.flowing()
	other.flowing()
	if n := v.count(`SELECT count(*)::text || ' ' || max(status)::text FROM vendor_web_requests WHERE path = '/ws'`); n != "1 101" {
		t.Errorf("the WebSocket's journal rows and status: %q, want \"1 101\"", n)
	}

	// Who sees it.
	code, body := v.api(http.MethodGet, "/sponsored/web-sessions", v.sponsor, f.orgA, "")
	list := listedSessions(body)
	if code != http.StatusOK || len(list) != 1 || list[0]["id"] != v.login || list[0]["user_id"] != v.vendor {
		t.Fatalf("the sponsor's list: %d %v", code, body)
	}
	if recent, _ := list[0]["recent_requests"].([]interface{}); len(recent) != 3 {
		t.Errorf("recent requests: %v, want 3", list[0]["recent_requests"])
	}
	code, body = v.api(http.MethodGet, "/vendor-web-sessions", f.adminA, f.orgA, "", "admin")
	if code != http.StatusOK || len(listedSessions(body)) != 1 {
		t.Errorf("the administrator's list: %d %v", code, body)
	}
	slugB := v.count(`SELECT slug FROM organizations WHERE id = $1::uuid`, f.orgB)
	refused := []struct {
		name, user, org, slug, path string
		roles                       []string
		want                        int
	}{
		{"another user", f.userA, f.orgA, "", "/sponsored/web-sessions", []string{"user"}, http.StatusNotFound},
		{"the vendor", v.vendor, f.orgA, "", "/sponsored/web-sessions", []string{"user"}, http.StatusNotFound},
		{"the vendor, as administration", v.vendor, f.orgA, "", "/vendor-web-sessions", []string{"user"}, http.StatusForbidden},
		{"another user, as administration", f.userA, f.orgA, "", "/vendor-web-sessions", []string{"user"}, http.StatusForbidden},
		{"another organization's administrator", f.adminB, f.orgB, slugB, "/vendor-web-sessions", []string{"admin"}, http.StatusNotFound},
	}
	for _, r := range refused {
		code, body := v.api(http.MethodGet, r.path, r.user, r.org, r.slug, r.roles...)
		if len(listedSessions(body)) != 0 {
			t.Errorf("%s sees the session: %d %v", r.name, code, body)
		}
		if code, body := v.api(http.MethodPost, r.path+"/"+v.login+"/end", r.user, r.org, r.slug, r.roles...); code != r.want {
			t.Errorf("%s ends the session: %d %v, want %d", r.name, code, body, r.want)
		}
	}
	if code := v.get(v.hostTwo, v.secondCookie, "/still"); code != http.StatusOK {
		t.Fatalf("after the refused ends the vendor was refused: %d", code)
	}

	// The sponsor ends it.
	if code, body := v.api(http.MethodPost, "/sponsored/web-sessions/"+v.login+"/end", v.sponsor, f.orgA, ""); code != http.StatusOK {
		t.Fatalf("the sponsor ends the session: %d %v", code, body)
	}
	expectCut(t, ws)
	other.flowing()
	before := v.count(`SELECT count(*)::text FROM vendor_web_requests`)
	for host, cookie := range map[string]string{v.hostOne: v.vendorCookie, v.hostTwo: v.secondCookie} {
		if code := v.get(host, cookie, "/after"); code == http.StatusOK {
			t.Errorf("%s still admits the ended session", host)
		}
	}
	if after := v.count(`SELECT count(*)::text FROM vendor_web_requests`); after != before {
		t.Errorf("refused requests were journaled: %s rows, were %s", after, before)
	}
	if n := v.count(`SELECT revoked::text FROM sessions WHERE id = $1`, v.login); n != "true" {
		t.Errorf("the login session is not ended: revoked=%s", n)
	}
	if code := v.get(v.hostOne, v.employeeCookie, "/employee-after"); code != http.StatusOK {
		t.Errorf("the employee was refused after the vendor's session ended: %d", code)
	}
	if code, body := v.api(http.MethodGet, "/sponsored/web-sessions", v.sponsor, f.orgA, ""); code != http.StatusOK || len(listedSessions(body)) != 0 {
		t.Errorf("the ended session is still listed: %d %v", code, body)
	}
	if code, _ := v.api(http.MethodPost, "/sponsored/web-sessions/"+v.login+"/end", v.sponsor, f.orgA, ""); code != http.StatusNotFound {
		t.Errorf("a second end: %d, want 404", code)
	}
}

// A request that cannot be journaled is not sent, the journal keeps a bounded
// number per session, and the retention setting removes what is older.
func TestTheVendorJournalFailsClosedIsBoundedAndExpires(t *testing.T) {
	v := newVendorWebFixture(t)
	f := v.p.f
	kept := journalKeep
	journalKeep = 3
	t.Cleanup(func() { journalKeep = kept })

	for _, path := range []string{"/1", "/2", "/3", "/4", "/5"} {
		if code := v.get(v.hostOne, v.vendorCookie, path); code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, code)
		}
	}
	paths := func() string {
		return v.count(`SELECT COALESCE(string_agg(path, ',' ORDER BY seq), '') FROM vendor_web_requests WHERE session_key = $1`, v.login)
	}
	if got := paths(); got != "/3,/4,/5" {
		t.Errorf("kept %q, want the three newest", got)
	}

	ctx := context.Background()
	v.p.svc.config.VendorWebJournalRetentionDays = 0
	f.liveExec(t, `UPDATE vendor_web_requests SET requested_at = NOW() - interval '40 days' WHERE path = '/3'`)
	if err := v.p.svc.purgeVendorWebJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if got := paths(); got != "/3,/4,/5" {
		t.Errorf("with no retention period the journal holds %q", got)
	}
	v.p.svc.config.VendorWebJournalRetentionDays = 30
	if err := v.p.svc.purgeVendorWebJournal(ctx); err != nil {
		t.Fatal(err)
	}
	if got := paths(); got != "/4,/5" {
		t.Errorf("after the sweep the journal holds %q, want \"/4,/5\"", got)
	}

	f.liveExec(t, `ALTER TABLE vendor_web_requests ADD CONSTRAINT test_unwritable CHECK (false) NOT VALID`)
	start := time.Now()
	tag := nextTag()
	if code := v.get(v.hostOne, v.vendorCookie, "/unrecorded?tag="+tag); code != http.StatusServiceUnavailable {
		t.Errorf("a request that cannot be journaled: %d, want 503", code)
	}
	select {
	case <-v.up.ended(tag):
		t.Error("the unrecorded request reached the application")
	case <-time.After(200 * time.Millisecond):
	}
	if time.Since(start) > 5*time.Second {
		t.Error("the refusal took too long")
	}
	if code := v.get(v.hostOne, v.employeeCookie, "/employee"); code != http.StatusOK {
		t.Errorf("an employee while the journal cannot be written: %d", code)
	}
}

// What the proxy still admits is listed and can be ended, however the session
// came to be, and what it no longer admits is not listed.
func TestALiveVendorWebSessionStaysListedAndEndable(t *testing.T) {
	v := newVendorWebFixture(t)
	f := v.p.f
	ctx := context.Background()
	rdb := v.p.svc.redis
	listed := func() []map[string]interface{} {
		t.Helper()
		code, body := v.api(http.MethodGet, "/vendor-web-sessions", f.adminA, f.orgA, "", "admin")
		if code != http.StatusOK {
			t.Fatalf("the administrator's list: %d %v", code, body)
		}
		return listedSessions(body)
	}
	requests := func(s map[string]interface{}) int {
		recent, _ := s["recent_requests"].([]interface{})
		return len(recent)
	}

	// The login session runs out before the proxy session does.
	f.liveExec(t, `UPDATE sessions SET expires_at = NOW() - interval '1 minute' WHERE id = $1::uuid`, v.login)
	if code := v.get(v.hostOne, v.vendorCookie, "/past-login"); code != http.StatusOK {
		t.Fatalf("the proxy session past its login session's expiry: %d", code)
	}
	if got := listed(); len(got) != 1 || requests(got[0]) != 1 {
		t.Errorf("a session the proxy admits is listed as %v", got)
	}

	// A sign-out leaves the marker the proxy refuses the session by.
	marker := "revoked_session:" + v.login
	if err := rdb.RevocationDB().Set(ctx, marker, "1", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if got := listed(); len(got) != 0 {
		t.Errorf("a signed-out session is listed: %v", got)
	}
	if err := rdb.RevocationDB().Del(ctx, marker).Err(); err != nil {
		t.Fatal(err)
	}

	// An earlier release noted neither the person's type nor, in the row, the
	// login session.
	key := "proxy_session:" + hashToken(v.secondCookie)
	raw, err := rdb.Client.Get(ctx, key).Bytes()
	if err != nil {
		t.Fatal(err)
	}
	blob := map[string]interface{}{}
	if err := json.Unmarshal(raw, &blob); err != nil {
		t.Fatal(err)
	}
	delete(blob, "external")
	raw, _ = json.Marshal(blob)
	if err := rdb.Client.Set(ctx, key, raw, time.Hour).Err(); err != nil {
		t.Fatal(err)
	}
	f.liveExec(t, `UPDATE proxy_sessions SET login_session_id = NULL WHERE id = $1::uuid`, blob["id"])
	if code := v.get(v.hostTwo, v.secondCookie, "/from-before"); code != http.StatusOK {
		t.Fatalf("a session from before the journal: %d", code)
	}
	found := false
	for _, s := range listed() {
		if s["id"] == blob["id"] {
			found = requests(s) == 1
		}
	}
	if !found {
		t.Errorf("the session from before the journal is not listed with its request: %v", listed())
	}

	// A sign-in that names no login session: ending it ends the user's others.
	delete(v.p.issuer.sub, "sid")
	ck, _ := v.p.signIn(t, v.hostOne, "")
	if code := v.get(v.hostOne, ck.Value, "/no-login-session"); code != http.StatusOK {
		t.Fatalf("a sign-in without a login session: %d", code)
	}
	id := v.count(`SELECT session_key FROM vendor_web_requests WHERE path = '/no-login-session'`)
	if code, body := v.api(http.MethodPost, "/vendor-web-sessions/"+id+"/end", f.adminA, f.orgA, "", "admin"); code != http.StatusOK {
		t.Fatalf("the administrator ends the session: %d %v", code, body)
	}
	for _, s := range []struct{ host, cookie string }{
		{v.hostOne, ck.Value}, {v.hostOne, v.vendorCookie}, {v.hostTwo, v.secondCookie},
	} {
		if code := v.get(s.host, s.cookie, "/after"); code == http.StatusOK {
			t.Errorf("%s still admits an ended session", s.host)
		}
	}
	if n := v.count(`SELECT count(*)::text FROM vendor_web_requests WHERE path = '/after'`); n != "0" {
		t.Errorf("%s refused requests were journaled", n)
	}
	if got := listed(); len(got) != 0 {
		t.Errorf("ended sessions are listed: %v", got)
	}
	if code := v.get(v.hostOne, v.employeeCookie, "/employee"); code != http.StatusOK {
		t.Errorf("the employee was refused: %d", code)
	}
}

// decide asks the forward-auth endpoint about one request, as APISIX does for
// a route whose data it carries itself.
func (v *vendorWebFixture) decide(host, cookie, method, uri string) int {
	v.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, v.p.srv.URL+decidePath, nil)
	req.Host = v.p.ownHost
	// The access API's authentication stands in front of decide, as in a
	// deployment outside development.
	req.Header.Set("Authorization", "Bearer "+v.p.issuer.bearer(v.t, v.p.f.userA, v.p.f.orgA))
	req.Header.Set("X-Forwarded-Host", host)
	if method != "" {
		req.Header.Set("X-Forwarded-Method", method)
	}
	if uri != "" {
		req.Header.Set("X-Forwarded-Uri", uri)
	}
	req.AddCookie(&http.Cookie{Name: liveTestCookie, Value: cookie})
	resp, err := v.p.client.Do(req)
	if err != nil {
		v.t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// A request APISIX carries itself is journaled where forward-auth sees it,
// under the same rules as one the proxy carries, and once.
func TestAVendorsForwardAuthRequestsAreJournaled(t *testing.T) {
	v := newVendorWebFixture(t)
	f := v.p.f
	journal := func() string {
		return v.count(`SELECT COALESCE(string_agg(method || ' ' || path || ' ' || COALESCE(status::text, '-'), ',' ORDER BY seq), '')
			FROM vendor_web_requests WHERE org_id = $1::uuid`, f.orgA)
	}

	if code := v.decide(v.hostOne, v.vendorCookie, "POST", "/a%3Fb/upload?token=QUERYSECRET"); code != http.StatusOK {
		t.Fatalf("decide for the vendor: %d", code)
	}
	if got, want := journal(), "POST /a%3Fb/upload -"; got != want {
		t.Fatalf("journal = %q, want %q", got, want)
	}
	if code := v.decide(v.hostOne, v.employeeCookie, "GET", "/employee"); code != http.StatusOK {
		t.Fatalf("decide for an employee: %d", code)
	}
	// A request forward-auth does not admit, and one the proxy carries, are
	// not written a second time here.
	if code := v.decide(v.hostTwo, v.vendorCookie, "GET", "/wrong-host"); code == http.StatusOK {
		t.Fatal("a session was admitted on another host")
	}
	if code := v.get(v.hostOne, v.vendorCookie, "/proxied"); code != http.StatusOK {
		t.Fatalf("proxied: %d", code)
	}
	if got, want := journal(), "POST /a%3Fb/upload -,GET /proxied 200"; got != want {
		t.Fatalf("journal = %q, want %q", got, want)
	}

	// What cannot be recorded is not admitted: an edge that does not say what
	// was asked, and a journal that cannot be written.
	for _, miss := range [][2]string{{"", "/x"}, {"GET", ""}, {"GET", "not a uri"}} {
		if code := v.decide(v.hostOne, v.vendorCookie, miss[0], miss[1]); code != http.StatusServiceUnavailable {
			t.Errorf("decide with method %q and uri %q: %d, want 503", miss[0], miss[1], code)
		}
	}
	f.liveExec(t, `ALTER TABLE vendor_web_requests ADD CONSTRAINT test_unwritable CHECK (false) NOT VALID`)
	if code := v.decide(v.hostOne, v.vendorCookie, "GET", "/unrecorded"); code != http.StatusServiceUnavailable {
		t.Errorf("decide while the journal cannot be written: %d, want 503", code)
	}
	if code := v.decide(v.hostOne, v.employeeCookie, "GET", "/employee"); code != http.StatusOK {
		t.Errorf("an employee while the journal cannot be written: %d", code)
	}
}
