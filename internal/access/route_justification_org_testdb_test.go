package access

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// seedSessionOfOrg is a proxy session as sign-in writes it: the session blob
// carries the organization the person signed in to, which the route is held to.
func seedSessionOfOrg(t *testing.T, f *adminGateFixture, e *adminGateEngine, m markSession) liveProxySession {
	t.Helper()
	s := f.seedMarkSession(t, e, m)
	raw, err := e.svc.redis.Client.Get(f.ctx, "proxy_session:"+hashToken(s.token)).Bytes()
	if err != nil {
		t.Fatalf("read the session blob: %v", err)
	}
	var blob map[string]interface{}
	if err := json.Unmarshal(raw, &blob); err != nil {
		t.Fatal(err)
	}
	blob["org_id"] = m.org
	out, err := json.Marshal(blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.redis.Client.Set(f.ctx, "proxy_session:"+hashToken(s.token), out, time.Hour).Err(); err != nil {
		t.Fatalf("write the session blob: %v", err)
	}
	return s
}

// M3: the justification form and its submit answer only a session of the
// route's own organization. A person of another organization who presents a
// session on the route's host is sent to sign in, is shown no form and gets no
// token; a submit from it is sent to sign in and nothing is recorded. The route's own
// person gets the form, and a reason from it is audited and remembered.
func TestAJustificationIsAskedAndAcceptedOnlyFromTheRoutesOwnOrganization(t *testing.T) {
	gin.SetMode(gin.TestMode)
	f := newAdminGateFixture(t)
	e := f.serve(t, f.db)
	var hits atomic.Int32
	upstream := scriptedUpstream(t, func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "upstream-ok")
	})
	host := "payroll-org-" + f.suffix + ".example.test"
	routeID := f.seedProxyRoute(t, f.orgA, host, upstream)
	f.liveExec(t, `UPDATE proxy_routes SET require_justification = true, justification_ttl_minutes = 30 WHERE id = $1::uuid`, routeID)
	outsider := f.seedExtraUser(t, f.orgB, "outsider")
	started := time.Now().Add(-time.Minute)
	foreign := seedSessionOfOrg(t, f, e, markSession{org: f.orgB, user: outsider, route: routeID, started: started, dated: true})
	own := seedSessionOfOrg(t, f, e, markSession{org: f.orgA, user: f.userA, route: routeID, started: started, dated: true})

	svc := e.svc
	r := gin.New()
	r.GET("/access/.auth/justify", svc.handleJustifyForm)
	r.POST("/access/.auth/justify", svc.handleJustifySubmit)
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type answer struct {
		code     int
		location string
		body     string
	}
	do := func(method, cookie string, form url.Values) answer {
		t.Helper()
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequest(method, srv.URL+"/access/.auth/justify?redirect_url=%2Fsalaries", body)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
		req.AddCookie(&http.Cookie{Name: hostSessionName, Value: cookie})
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return answer{code: resp.StatusCode, location: resp.Header.Get("Location"), body: string(b)}
	}
	auditedFor := func(user string) int {
		t.Helper()
		var n int
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT count(*) FROM unified_audit_events WHERE event_type = $1 AND user_id = $2::uuid`,
			auditAccessJustified, user).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	tokenRE := regexp.MustCompile(`name="token" value="([0-9a-f]{32})"`)

	// Refused: a person of organization B on A's route is not shown the form.
	if w := do(http.MethodGet, foreign.token, nil); w.code == http.StatusOK || strings.Contains(w.body, `name="token"`) {
		t.Fatalf("the form was shown to a person of another organization: %d", w.code)
	} else if w.code != http.StatusFound || !strings.HasPrefix(w.location, "/access/.auth/login") {
		t.Fatalf("another organization's session at the form: %d %q, want a sign-in redirect", w.code, w.location)
	}
	// Refused: a submit from that session with a token the form never issued
	// is refused, and nothing is recorded or remembered for it.
	made := url.Values{"token": {strings.Repeat("0", 32)}, "reason": {"monthly payroll close"}, "redirect_url": {"/salaries"}}
	if w := do(http.MethodPost, foreign.token, made); w.code != http.StatusFound || !strings.HasPrefix(w.location, "/access/.auth/login") {
		t.Fatalf("a submit from another organization's session answered %d %q, want a sign-in redirect", w.code, w.location)
	}
	if n := auditedFor(outsider); n != 0 {
		t.Fatalf("another organization's justification was recorded %d times, want none", n)
	}
	if n := svc.redis.Client.Exists(f.ctx, justifiedKey(foreign.id, routeID)).Val(); n != 0 {
		t.Fatal("another organization's session was remembered as justified")
	}
	if hits.Load() != 0 {
		t.Fatalf("the application was reached %d times before a reason", hits.Load())
	}

	// Allowed: the route's own person is shown the form, and a reason from it is
	// audited with that person and remembered for this session.
	w := do(http.MethodGet, own.token, nil)
	m := tokenRE.FindStringSubmatch(w.body)
	if w.code != http.StatusOK || m == nil {
		t.Fatalf("the route's own person at the form: %d %s", w.code, w.body)
	}
	const reason = "monthly payroll close for October"
	w = do(http.MethodPost, own.token, url.Values{"token": {m[1]}, "reason": {reason}, "redirect_url": {"/salaries"}})
	if w.code != http.StatusSeeOther || w.location != "/salaries" {
		t.Fatalf("the route's own person's reason: %d %q %s", w.code, w.location, w.body)
	}
	if n := auditedFor(f.userA); n != 1 {
		t.Fatalf("the route's own person's reason was recorded %d times, want 1", n)
	}
	if n := svc.redis.Client.Exists(f.ctx, justifiedKey(own.id, routeID)).Val(); n != 1 {
		t.Fatal("the route's own person's session was not remembered as justified")
	}
}
