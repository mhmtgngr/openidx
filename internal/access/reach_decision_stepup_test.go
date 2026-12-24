package access

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/accessdecision"
	"github.com/openidx/openidx/internal/common/database"
)

func TestOnlyStepUp(t *testing.T) {
	if !onlyStepUp([]string{accessdecision.ReasonStepUp}) {
		t.Fatal("a fresh factor alone is a step-up")
	}
	if onlyStepUp([]string{accessdecision.ReasonStepUp, accessdecision.ReasonNotAssigned}) {
		t.Fatal("a second reason is not cured by a fresh factor")
	}
}

func TestStepUpReturnTarget(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		name, method, uri, fwdURI, fwdMethod, want string
		ok                                         bool
	}{
		{"proxy GET", http.MethodGet, "/app/page?x=1", "", "", "/app/page?x=1", true},
		{"proxy POST", http.MethodPost, "/app/form", "", "", "/app/form", false},
		{"forward-auth GET", http.MethodGet, "/access/.auth/decide", "/app/page", "GET", "/app/page", true},
		{"forward-auth POST", http.MethodGet, "/access/.auth/decide", "/app/form", "POST", "/app/form", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(tc.method, tc.uri, nil)
			if tc.fwdURI != "" {
				c.Request.Header.Set("X-Forwarded-Uri", tc.fwdURI)
				c.Request.Header.Set("X-Forwarded-Method", tc.fwdMethod)
			}
			got, ok := stepUpReturnTarget(c)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("got %q %v, want %q %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// A situation with a judged fresh factor is a different cache entry from one
// without: a decision taken on a fresh session must not answer for a stale one.
func TestSituationKeySeparatesFreshness(t *testing.T) {
	base := situation{known: true, country: "TR", risk: 10}
	fresh, stale := base, base
	fresh.mfaKnown, fresh.freshMFA = true, true
	stale.mfaKnown = true
	if base.key() == fresh.key() || fresh.key() == stale.key() {
		t.Fatalf("keys collide: %q %q %q", base.key(), fresh.key(), stale.key())
	}
}

// The fresh-factor condition was left unjudged, which admits, for a session that
// could not show a factor at all. Only a service without a database cannot say.
func TestASessionThatCannotShowAFreshFactorIsStale(t *testing.T) {
	if known, _ := (&Service{}).loginSessionFreshness(t.Context(), &ProxySession{}, "org"); known {
		t.Fatal("judged without a database")
	}
	// The pool connects on first use, and nothing listens there: every read fails.
	pool, err := pgxpool.New(t.Context(), "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := &Service{db: &database.PostgresDB{Pool: database.NewScopedPool(pool)}, logger: zap.NewNop()}
	for name, session := range map[string]*ProxySession{
		"names no login session":       {},
		"login session cannot be read": {loginSessionID: "33333333-0000-0000-0000-0000000000a1"},
	} {
		if known, fresh := s.loginSessionFreshness(t.Context(), session, "00000000-0000-0000-0000-000000000010"); !known || fresh {
			t.Errorf("%s: known=%v fresh=%v, want a stale factor", name, known, fresh)
		}
	}
}
