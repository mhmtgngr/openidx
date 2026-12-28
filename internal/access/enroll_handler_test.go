package access

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/revocation"
)

// The enroll door must refuse a caller that presents no session, token, or
// passkey — this is the Tier-0 gate's fail-closed default.
func TestEnrollRejectsWithoutEntitlement(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/access/enroll", strings.NewReader(`{}`))
	c.Request.Header.Set("Content-Type", "application/json")

	svc := &Service{logger: zap.NewNop()}
	svc.handleEnroll(c)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("no entitlement → %d, want 401", w.Code)
	}
	if !strings.Contains(w.Body.String(), "entitlement required") {
		t.Errorf("body = %q, want 'entitlement required'", w.Body.String())
	}
}

// A passkey-only body is refused with a clear message (deferred, not faked).
func TestEnrollPasskeyDeferred(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/access/enroll",
		strings.NewReader(`{"passkey":{"id":"abc"}}`))
	c.Request.Header.Set("Content-Type", "application/json")

	svc := &Service{logger: zap.NewNop()}
	svc.handleEnroll(c)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("passkey-only → %d, want 401", w.Code)
	}
	if !strings.Contains(w.Body.String(), "passkey enrollment not supported") {
		t.Errorf("body = %q, want the passkey-deferred message", w.Body.String())
	}
}

// A forged/unsigned bearer must NOT be accepted as a session (JWKS unconfigured
// on the bare Service → VerifyBearerToken fails closed), so the caller falls
// through to the no-entitlement 401 rather than being trusted.
func TestEnrollForgedBearerFailsClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/v1/access/enroll", strings.NewReader(`{}`))
	c.Request.Header.Set("Content-Type", "application/json")
	// An unsigned/forged JWT-looking token.
	c.Request.Header.Set("Authorization", "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhdHRhY2tlciJ9.")

	svc := &Service{logger: zap.NewNop()} // oauthJWKSURL empty → verification fails closed
	svc.handleEnroll(c)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("forged bearer → %d, want 401 (must not be trusted)", w.Code)
	}
}

// enrollmentJWTExpired is the guard that fixes the mobile "JWT expired 31 days
// ago" bug: the mint path must treat a stale/absent/garbage OTT as expired so it
// re-issues a fresh one instead of handing back the cached copy forever.
func TestEnrollmentJWTExpired(t *testing.T) {
	sign := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		s, _ := tok.SignedString([]byte("test-key-unimportant-parseunverified"))
		return s
	}

	cases := []struct {
		name  string
		token string
		want  bool
	}{
		{"future exp is fresh", sign(jwt.MapClaims{"exp": time.Now().Add(time.Hour).Unix()}), false},
		{"past exp is expired", sign(jwt.MapClaims{"exp": time.Now().Add(-time.Hour).Unix()}), true},
		{"about-to-lapse within skew is expired", sign(jwt.MapClaims{"exp": time.Now().Add(30 * time.Second).Unix()}), true},
		{"missing exp is expired", sign(jwt.MapClaims{"sub": "x"}), true},
		{"garbage is expired", "not-a-jwt", true},
		{"empty is expired", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := enrollmentJWTExpired(c.token); got != c.want {
				t.Errorf("enrollmentJWTExpired(%s) = %v, want %v", c.name, got, c.want)
			}
		})
	}
}

// The door takes a session only when its token was issued for enrolling a
// device and has not been revoked.
func TestEnrollNeedsAnUnrevokedEnrolmentToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	mini := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mini.Addr()})
	defer rdb.Close()
	s := &Service{logger: zap.NewNop(), oauthJWKSURL: bearerJWKS(t)}
	enroll := func(bearer string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = inOrg(httptest.NewRequest(http.MethodPost, "/api/v1/access/enroll", strings.NewReader(`{}`)), bearerOrgA)
		c.Request.Header.Set("Authorization", "Bearer "+bearer)
		middleware.RevocationRecord(rdb, zap.NewNop())(c)
		if sub, _, err := s.resolveEnrollSubject(c, &darkEnrollRequest{}); err == nil {
			c.String(http.StatusOK, sub)
			return w
		}
		s.handleEnroll(c)
		return w
	}

	console := scopedBearer(t, bearerOrgA, "openid profile email")
	if w := enroll(console); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "insufficient_scope") {
		t.Errorf("a console token: %d %s, want 403 insufficient_scope", w.Code, w.Body.String())
	}
	device := bearerFor(t, bearerOrgA)
	if w := enroll(device); w.Code != http.StatusOK || w.Body.String() != bearerSubject {
		t.Errorf("a token with the scope: %d %s, want %s", w.Code, w.Body.String(), bearerSubject)
	}
	if err := revocation.RevokeUserTokens(context.Background(), rdb, bearerSubject); err != nil {
		t.Fatal(err)
	}
	if w := enroll(device); w.Code != http.StatusUnauthorized {
		t.Errorf("a token from before the revocation: %d %s, want 401", w.Code, w.Body.String())
	}
}

// The ticket the door hands out is good for fifteen minutes, whatever longer
// one is stored or pending.
func TestEnrollTicketIsShortLived(t *testing.T) {
	ticket := func(exp time.Time) string {
		s, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"exp": exp.Unix()}).SignedString([]byte("k"))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	week := ticket(time.Now().Add(7 * 24 * time.Hour))
	if !enrollmentJWTOutlives(week, enrollTicketTTL) {
		t.Error("a week-long ticket passes for a short one")
	}
	if enrollmentJWTOutlives(ticket(time.Now().Add(enrollTicketTTL)), enrollTicketTTL) {
		t.Error("a fifteen-minute ticket is taken for a longer one")
	}

	pending := week
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/enrollments"):
			_, _ = w.Write([]byte(`{"data":[{"id":"e1","method":"ott"}]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/enrollments/e1/refresh"):
			var body struct {
				ExpiresAt time.Time `json:"expiresAt"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			pending = ticket(body.ExpiresAt)
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"enrollment":{"ott":{"jwt":"` + pending + `"}}}}`))
		}
	}))
	defer srv.Close()
	got, err := newTestZitiManager(t, srv.URL).ReEnrollIdentity(context.Background(), "id1", enrollTicketTTL)
	if err != nil {
		t.Fatal(err)
	}
	if enrollmentJWTExpired(got) || enrollmentJWTOutlives(got, enrollTicketTTL) {
		t.Error("the refreshed ticket is not a fifteen-minute one")
	}
}
