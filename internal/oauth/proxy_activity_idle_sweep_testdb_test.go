package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/openidx/openidx/internal/access"
	"github.com/openidx/openidx/internal/common/gatecookie"
	"github.com/openidx/openidx/internal/common/orgctx"
)

// A SIGN-IN USED THROUGH THE ACCESS PROXY IS NOT IDLE.
//
// The proxy reads the revoked_session marker of the login session a proxy
// session was signed in from, so the idle sweep below now ends application
// sessions too. The proxy holds no refresh token of that sign-in, so without
// recording its own requests the sweep would end a session in constant use.
func TestTheIdleSweepCountsUseThroughTheAccessProxy(t *testing.T) {
	f := newSessionEndFixture(t)
	user := f.seedUser(t, "proxy-user")

	host := "idle-" + f.suffix + ".example.test"
	var route string
	if err := f.db.Pool.QueryRow(context.Background(), `
		INSERT INTO proxy_routes (org_id, name, from_url, to_url, require_auth)
		VALUES ($1::uuid, $2, $3, $4, true) RETURNING id::text`,
		sessionEndOrg, host, "https://"+host, "http://app.example.test").Scan(&route); err != nil {
		t.Fatalf("seed route: %v", err)
	}
	// The edge's forward-auth question, which admits and records a request as
	// the proxy does, without an upstream to reach.
	proxy := gin.New()
	access.RegisterRoutes(proxy, access.NewService(f.db, f.rc, f.cfg, zap.NewNop()), inDefaultOrg, asAdmin(user))

	// signIn leaves what a sign-in to the application leaves: the login
	// session, last seen longer ago than the 30-minute idle timeout, and a
	// proxy session signed in from it.
	signIn := func() (sid, token string) {
		t.Helper()
		sid, token = uuid.NewString(), "proxy-"+uuid.NewString()
		if _, err := f.db.Pool.Exec(context.Background(), `
			INSERT INTO sessions (id, user_id, client_id, started_at, last_seen_at, expires_at, org_id)
			VALUES ($1::uuid, $2::uuid, 'access-proxy', NOW() - interval '2 hours',
			        NOW() - interval '31 minutes', NOW() + interval '22 hours', $3::uuid)`,
			sid, user, sessionEndOrg); err != nil {
			t.Fatalf("seed login session: %v", err)
		}
		sum := sha256.Sum256([]byte(token))
		hash := hex.EncodeToString(sum[:])
		var id string
		if err := f.db.Pool.QueryRow(context.Background(), `
			INSERT INTO proxy_sessions (org_id, user_id, route_id, session_token, ip_address, user_agent, started_at, expires_at)
			VALUES ($1::uuid, $2::uuid, $3::uuid, $4, '203.0.113.9', 'test', NOW() - interval '2 hours', NOW() + interval '1 hour')
			RETURNING id::text`, sessionEndOrg, user, route, hash).Scan(&id); err != nil {
			t.Fatalf("seed proxy session: %v", err)
		}
		started := time.Now().Add(-2 * time.Hour)
		blob, err := json.Marshal(map[string]interface{}{
			"id": id, "user_id": user, "host": host, "sid": sid, "roles": []string{}, "org_id": sessionEndOrg,
			"expires": time.Now().Add(time.Hour).Unix(), "last_active": time.Now().Add(-time.Minute).Unix(),
			"iat": started.Unix(), "granted_at_us": started.UnixMicro(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := f.rc.Client.Set(context.Background(), "proxy_session:"+hash, blob, time.Hour).Err(); err != nil {
			t.Fatalf("seed blob: %v", err)
		}
		return sid, token
	}
	get := func(token string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/access/auth/decide", nil)
		req.Header.Set("X-Forwarded-Host", host)
		req.AddCookie(&http.Cookie{Name: gatecookie.ProxySession(false), Value: token})
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, req)
		return w.Code
	}

	usedSID, used := signIn()
	idleSID, idle := signIn()
	if code := get(used); code != http.StatusOK {
		t.Fatalf("the request that uses the sign-in: %d", code)
	}

	f.svc.processExpiredSessions(orgctx.WithBypassRLS(context.Background()))

	revoked := func(sid string) bool {
		t.Helper()
		var r bool
		if err := f.db.Pool.QueryRow(context.Background(),
			`SELECT COALESCE(revoked, false) FROM sessions WHERE id = $1::uuid`, sid).Scan(&r); err != nil {
			t.Fatalf("read session: %v", err)
		}
		return r
	}
	if revoked(usedSID) {
		t.Error("the sweep ended a sign-in that was in use through the proxy")
	}
	if code := get(used); code != http.StatusOK {
		t.Errorf("the application session in use: %d, want 200", code)
	}
	if !revoked(idleSID) {
		t.Error("the sweep left a sign-in nobody used")
	}
	if code := get(idle); code != http.StatusUnauthorized {
		t.Errorf("the application session left idle: %d, want 401", code)
	}
}
