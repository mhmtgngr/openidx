package oauth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// A wrong client secret is a guess at one. The token endpoint answered 401 and
// the audit trail said nothing.
func TestAClientThatFailsToAuthenticateIsAudited(t *testing.T) {
	f := newSessionEndFixture(t)
	grant := func(secret string) int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {f.clientID}, "client_secret": {secret}}
		c.Request = httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode())).WithContext(f.orgCtx)
		c.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		f.svc.handleClientCredentialsGrant(c)
		return w.Code
	}
	recorded := func() (n int) {
		if err := f.db.Pool.QueryRow(f.orgCtx, `
			SELECT COUNT(*) FROM audit_events
			WHERE action = 'client_authentication' AND outcome = 'failure' AND target_id = $1`, f.clientID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if got := grant(f.secret); got != http.StatusOK {
		t.Fatalf("the right secret: %d", got)
	}
	if got := grant("a-guess"); got != http.StatusUnauthorized {
		t.Fatalf("a wrong secret: %d, want 401", got)
	}
	// The write runs beside the answer.
	for end := time.Now().Add(5 * time.Second); recorded() == 0 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	if got := recorded(); got != 1 {
		t.Errorf("%d failures recorded, want the wrong secret alone", got)
	}
}
