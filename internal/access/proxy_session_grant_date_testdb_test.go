package access

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/openidx/openidx/internal/revocation"
)

// grantedAt makes the next tokens date from issued: their iat and the private
// grant-time claim, as an OpenIDX access token from the code grant carries.
func (i *proxyIssuer) grantedAt(issued time.Time) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.sub["iat"] = issued.Unix()
	i.sub[revocation.GrantedAtClaim] = issued.UnixMicro()
}

// undatedTokens makes the next tokens carry neither iat nor the grant claim.
func (i *proxyIssuer) undatedTokens() {
	i.mu.Lock()
	defer i.mu.Unlock()
	delete(i.sub, "iat")
	delete(i.sub, revocation.GrantedAtClaim)
}

// sessionBlobDate reads the date a session's blob records.
func sessionBlobDate(t *testing.T, p *proxyFlow, cookieValue string) (iat, grantedMicros int64) {
	t.Helper()
	raw, err := p.svc.redis.Client.Get(context.Background(), "proxy_session:"+hashToken(cookieValue)).Bytes()
	if err != nil {
		t.Fatalf("read the session blob: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	a, _ := m["iat"].(float64)
	b, _ := m["granted_at_us"].(float64)
	return int64(a), int64(b)
}

// A SESSION DATES FROM ITS TOKEN'S GRANT, SO A CUT THAT FALLS BETWEEN THE GRANT AND THE SIGN-IN IS NOT LOST.
//
// A code issued before a user's access is cut and redeemed after it used to
// become a session nothing refused. The session now records the grant time the
// token carries, and the mark refuses it on its first request. A token with no
// date gets the sign-in's own time, so a new session is never undated.
func TestAProxySessionDatesFromItsGrant(t *testing.T) {
	p := newProxyFlow(t)
	upstream := newRecordingUpstream(t)
	host := p.routeHost("dated")
	p.f.seedProxyRoute(t, p.f.orgA, host, upstream.srv.URL)
	p.issuer.as(p.f.userA, "user-a@example.test")
	ctx := context.Background()

	// Allowed: a token granted before the sign-in, with no mark for the user, works.
	p.issuer.grantedAt(time.Now().Add(-time.Minute))
	cookie, _ := p.signIn(t, host, "/payslips")
	if iat, granted := sessionBlobDate(t, p, cookie.Value); iat <= 0 || granted <= 0 {
		t.Errorf("the blob records iat %d and grant %d, want both set from the token", iat, granted)
	}
	if r := p.get(t, host, "/payslips", cookie.Name+"="+cookie.Value, nil); r.status != http.StatusOK {
		t.Fatalf("a granted session with no mark: %d %q, want 200", r.status, r.body)
	}

	// Allowed: a token with no date gets the sign-in's own time, not zero.
	p.issuer.undatedTokens()
	before := time.Now().Add(-time.Second)
	undated, _ := p.signIn(t, host, "/payslips")
	iat, granted := sessionBlobDate(t, p, undated.Value)
	if iat < before.Unix() || granted < before.UnixMicro() {
		t.Errorf("an undated token's session records iat %d and grant %d, want the sign-in's time (after %d)", iat, granted, before.Unix())
	}
	if r := p.get(t, host, "/payslips", undated.Name+"="+undated.Value, nil); r.status != http.StatusOK {
		t.Errorf("an undated sign-in with no mark: %d %q, want 200", r.status, r.body)
	}

	// Allowed: a grant after the mark is a sign-in after the cut.
	if err := revocation.RevokeUserTokens(ctx, p.svc.redis.RevocationDB(), p.f.userA); err != nil {
		t.Fatalf("write the mark: %v", err)
	}
	time.Sleep(2 * time.Millisecond)
	p.issuer.grantedAt(time.Now())
	fresh, _ := p.signIn(t, host, "/payslips")
	if r := p.get(t, host, "/payslips", fresh.Name+"="+fresh.Value, nil); r.status != http.StatusOK {
		t.Errorf("a sign-in after the mark: %d %q, want 200", r.status, r.body)
	}

	// Refused: the code was issued before the cut and redeemed after it. The
	// grant is stamped before the mark, the sign-in completes, and the first
	// request with the cookie is refused and not forwarded.
	p.issuer.grantedAt(time.Now())
	time.Sleep(2 * time.Millisecond)
	if err := revocation.RevokeUserTokens(ctx, p.svc.redis.RevocationDB(), p.f.userA); err != nil {
		t.Fatalf("write the mark: %v", err)
	}
	seen := upstream.count()
	early, _ := p.signIn(t, host, "/payslips")
	if r := p.get(t, host, "/payslips", early.Name+"="+early.Value, nil); r.status != http.StatusUnauthorized {
		t.Errorf("a code issued before the cut and redeemed after it: %d %q, want 401", r.status, r.body)
	}
	if upstream.count() != seen {
		t.Error("a session dated before the cut reached the application")
	}
}
