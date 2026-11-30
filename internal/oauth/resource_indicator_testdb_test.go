package oauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/mcpserver"
)

// A token asked for a resource (RFC 8707) is a token for that resource only:
// its aud is the resource, it says which client holds it in client_id, and
// every later token of the same grant stays bound to the same resource. The
// one resource this server knows is the MCP endpoint (MCP_RESOURCE_URL); any
// other is refused with invalid_target rather than ignored, because a client
// that asked for a bound token and got an unbound one holds a token any of
// OpenIDX's APIs would take.
func TestAResourceBindsTheToken(t *testing.T) {
	f := newSessionEndFixture(t)
	const mcp = "https://idp.example.test/api/v1/access/mcp"
	f.cfg.MCPResourceURL = mcp
	ctx := context.Background()
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := f.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	exec(`UPDATE oauth_clients SET redirect_uris = '["https://rp.example.test/cb"]'::jsonb,
	      response_types = '["code"]'::jsonb, scopes = '["openid","offline_access"]'::jsonb WHERE client_id = $1`, f.clientID)
	user := f.seedUser(t, "ri-user")

	call := func(handler func(*gin.Context), method string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		var req *http.Request
		if method == http.MethodGet {
			req = httptest.NewRequest(method, "/oauth/authorize?"+form.Encode(), nil)
		} else {
			req = httptest.NewRequest(method, "/oauth/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		c.Request = req.WithContext(f.orgCtx)
		handler(c)
		return w
	}
	decode := func(w *httptest.ResponseRecorder) map[string]interface{} {
		body := map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return body
	}
	claimsOf := func(t *testing.T, tok string) jwt.MapClaims {
		t.Helper()
		claims := jwt.MapClaims{}
		if _, _, err := jwt.NewParser().ParseUnverified(tok, claims); err != nil {
			t.Fatalf("parse %q: %v", tok, err)
		}
		return claims
	}
	seq := 0
	code := func(resource string) string {
		t.Helper()
		seq++
		c := "ri-code-" + f.suffix + "-" + string(rune('a'+seq))
		exec(`INSERT INTO oauth_authorization_codes (code, client_id, user_id, redirect_uri, scope, state, nonce, code_challenge, code_challenge_method, expires_at, org_id, resource)
			VALUES ($1, $2, $3::uuid, 'https://rp.example.test/cb', 'openid offline_access', '', '', '', '', NOW() + interval '5 minutes', $4::uuid, $5)`,
			c, f.clientID, user, sessionEndOrg, resource)
		return c
	}
	exchange := func(c string, extra ...string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"grant_type": {"authorization_code"}, "code": {c}, "client_id": {f.clientID},
			"client_secret": {f.secret}, "redirect_uri": {"https://rp.example.test/cb"}}
		for i := 0; i+1 < len(extra); i += 2 {
			form.Add(extra[i], extra[i+1])
		}
		return call(f.svc.handleAuthorizationCodeGrant, http.MethodPost, form)
	}
	refresh := func(tok string, extra ...string) *httptest.ResponseRecorder {
		t.Helper()
		form := creds(f.clientID, f.secret, "grant_type", "refresh_token", "refresh_token", tok)
		for i := 0; i+1 < len(extra); i += 2 {
			form.Add(extra[i], extra[i+1])
		}
		return call(f.svc.handleRefreshTokenGrant, http.MethodPost, form)
	}
	authorize := func(resources ...string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"client_id": {f.clientID}, "redirect_uri": {"https://rp.example.test/cb"},
			"response_type": {"code"}, "scope": {"openid"}, "state": {"st"},
			"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}}
		for _, r := range resources {
			form.Add("resource", r)
		}
		return call(f.svc.handleAuthorize, http.MethodGet, form)
	}
	redirectError := func(w *httptest.ResponseRecorder) string {
		loc, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			return ""
		}
		return loc.Query().Get("error")
	}

	t.Run("AuthorizeRefusesAResourceItDoesNotKnow", func(t *testing.T) {
		for _, bad := range [][]string{
			{"https://elsewhere.example.test/api"},
			{mcp + "#frag"},
			{"not a url"},
			{mcp, "https://elsewhere.example.test/api"},
		} {
			w := authorize(bad...)
			if got := redirectError(w); got != "invalid_target" {
				t.Errorf("resource %v: %d, error %q; want a redirect with invalid_target", bad, w.Code, got)
			}
		}
	})

	t.Run("AuthorizeCarriesTheResourceToTheLogin", func(t *testing.T) {
		before := len(f.mini.Keys())
		w := authorize(mcp + "/")
		if got := redirectError(w); got != "" {
			t.Fatalf("a known resource was refused: %q", got)
		}
		found := false
		for _, k := range f.mini.Keys() {
			if !strings.HasPrefix(k, "login_session:") {
				continue
			}
			v, _ := f.mini.Get(k)
			var params map[string]string
			_ = json.Unmarshal([]byte(v), &params)
			if params["resource"] == mcp {
				found = true
			}
		}
		if !found {
			t.Errorf("the pending login does not carry the canonical resource (%d keys before, %v now)", before, f.mini.Keys())
		}
	})

	var boundRefresh string
	t.Run("TheCodeGrantBindsTheToken", func(t *testing.T) {
		w := exchange(code(mcp))
		body := decode(w)
		access, _ := body["access_token"].(string)
		if w.Code != http.StatusOK || access == "" {
			t.Fatalf("exchange: %d %v", w.Code, body)
		}
		claims := claimsOf(t, access)
		if claims["aud"] != mcp || claims["client_id"] != f.clientID {
			t.Errorf("aud %v, client_id %v; want %q and the client", claims["aud"], claims["client_id"], mcp)
		}
		// The fixture's client may call OpenIDX's APIs, and those APIs do not
		// read aud: a bound token must not say it may, or it would be good
		// there as well as at the resource.
		if _, says := claims[middleware.APIAccessClaim]; says {
			t.Errorf("a bound token carries %s: %v", middleware.APIAccessClaim, claims)
		}
		boundRefresh, _ = body["refresh_token"].(string)
		if boundRefresh == "" {
			t.Fatalf("no refresh token: %v", body)
		}
		// Naming the same resource again at the token endpoint is the same answer.
		w = exchange(code(mcp), "resource", mcp)
		if w.Code != http.StatusOK {
			t.Errorf("the same resource at the token endpoint: %d %v", w.Code, decode(w))
		}
	})

	t.Run("TheCodeGrantRefusesAnotherResource", func(t *testing.T) {
		for name, c := range map[string]string{"bound": code(mcp), "unbound": code("")} {
			w := exchange(c, "resource", "https://elsewhere.example.test/api")
			if body := decode(w); w.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
				t.Errorf("%s code with another resource: %d %v", name, w.Code, body)
			}
		}
		// A code minted without a resource cannot be turned into a bound token.
		w := exchange(code(""), "resource", mcp)
		if body := decode(w); w.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
			t.Errorf("an unbound code asking for the resource: %d %v", w.Code, body)
		}
	})

	t.Run("WithoutAResourceNothingChanges", func(t *testing.T) {
		w := exchange(code(""))
		body := decode(w)
		access, _ := body["access_token"].(string)
		if w.Code != http.StatusOK || access == "" {
			t.Fatalf("exchange: %d %v", w.Code, body)
		}
		if aud := claimsOf(t, access)["aud"]; aud != f.clientID {
			t.Errorf("aud = %v, want the client", aud)
		}
	})

	t.Run("RefreshKeepsTheResource", func(t *testing.T) {
		if boundRefresh == "" {
			t.Skip("no bound refresh token")
		}
		w := refresh(boundRefresh, "resource", "https://elsewhere.example.test/api")
		if body := decode(w); w.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
			t.Errorf("refresh to another resource: %d %v", w.Code, body)
		}
		w = refresh(boundRefresh)
		body := decode(w)
		access, _ := body["access_token"].(string)
		if w.Code != http.StatusOK || access == "" {
			t.Fatalf("refresh: %d %v", w.Code, body)
		}
		if aud := claimsOf(t, access)["aud"]; aud != mcp {
			t.Errorf("a refreshed token's aud = %v, want %q", aud, mcp)
		}
		next, _ := body["refresh_token"].(string)
		if next == "" {
			t.Fatal("no rotated refresh token")
		}
		w = refresh(next)
		if access, _ := decode(w)["access_token"].(string); access == "" || claimsOf(t, access)["aud"] != mcp {
			t.Errorf("the rotated chain lost the resource: %d %v", w.Code, decode(w))
		}
	})

	t.Run("AnUnboundRefreshCannotAskForTheResource", func(t *testing.T) {
		_, tok := f.newSession(t, user)
		w := refresh(tok, "resource", mcp)
		if body := decode(w); w.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
			t.Errorf("an unbound refresh asking for the resource: %d %v", w.Code, body)
		}
	})

	t.Run("ClientCredentialsTakeNoResource", func(t *testing.T) {
		w := call(f.svc.handleClientCredentialsGrant, http.MethodPost,
			creds(f.clientID, f.secret, "grant_type", "client_credentials", "resource", mcp))
		if body := decode(w); w.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
			t.Errorf("client credentials with a resource: %d %v", w.Code, body)
		}
	})

	// The flows that cannot carry a resource refuse one, rather than mint the
	// unbound token a client that asked for a bound one would not expect.
	t.Run("TheFlowsThatCannotCarryAResourceRefuseOne", func(t *testing.T) {
		w := call(f.svc.handleDeviceAuthorization, http.MethodPost,
			creds(f.clientID, f.secret, "scope", "openid", "resource", mcp))
		if body := decode(w); w.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
			t.Errorf("device authorization with a resource: %d %v", w.Code, body)
		}

		wc := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(wc)
		raw, _ := json.Marshal(map[string]string{"client_id": f.clientID, "redirect_uri": "https://rp.example.test/cb",
			"response_type": "code", "scope": "openid", "resource": mcp})
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(string(raw)))
		req.Header.Set("Content-Type", "application/json")
		c.Request = req.WithContext(f.orgCtx)
		c.Set("user_id", user)
		f.svc.handleAuthorizeConsent(c)
		if body := decode(wc); wc.Code != http.StatusBadRequest || body["error"] != "invalid_target" {
			t.Errorf("the JSON consent endpoint with a resource: %d %v", wc.Code, body)
		}

		wv := httptest.NewRecorder()
		cv, _ := gin.CreateTestContext(wv)
		cv.Request = httptest.NewRequest(http.MethodGet, "/oauth/authorize/v2?client_id=x&redirect_uri=https://rp.example.test/cb&response_type=code&resource="+url.QueryEscape(mcp), nil)
		if _, err := (&AuthorizeHandler{}).parseAuthorizeRequest(cv); err == nil {
			t.Error("/oauth/authorize/v2 took a resource it cannot carry")
		}
	})

	t.Run("WithNoMCPResourceConfiguredEveryResourceIsRefused", func(t *testing.T) {
		f.cfg.MCPResourceURL = ""
		defer func() { f.cfg.MCPResourceURL = mcp }()
		if got := redirectError(authorize(mcp)); got != "invalid_target" {
			t.Errorf("authorize: error %q, want invalid_target", got)
		}
	})
}

// The client a token belongs to is its client_id claim; aud names it only on
// a token minted before that claim existed, or one without a resource.
func TestTokenClientID(t *testing.T) {
	for _, tc := range []struct {
		claims map[string]interface{}
		want   string
	}{
		{map[string]interface{}{"client_id": "app", "aud": "https://idp.example.test/mcp"}, "app"},
		{map[string]interface{}{"aud": "legacy"}, "legacy"},
		{map[string]interface{}{"aud": []interface{}{"first", "second"}}, "first"},
		{map[string]interface{}{}, ""},
	} {
		if got := tokenClientID(tc.claims); got != tc.want {
			t.Errorf("tokenClientID(%v) = %q, want %q", tc.claims, got, tc.want)
		}
	}
}

// The MCP endpoint's protected resource metadata (RFC 9728) is served here,
// where /.well-known/ is: it names the resource, this server as the one that
// issues its tokens, the scope it asks for and how a token is sent. Both the
// path-suffixed address (the one the endpoint's 401 points at) and the bare
// one answer; with no MCP resource configured neither does.
func TestProtectedResourceMetadata(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Service{issuer: "https://idp.example.test", config: &config.Config{}}
	get := func(path string) (int, map[string]interface{}) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, path, nil)
		s.handleProtectedResourceMetadata(c)
		body := map[string]interface{}{}
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	if code, _ := get("/.well-known/oauth-protected-resource/api/v1/access/mcp"); code != http.StatusNotFound {
		t.Errorf("no MCP resource configured: %d, want 404", code)
	}
	s.config.MCPResourceURL = "https://idp.example.test/api/v1/access/mcp/"
	for _, path := range []string{"/.well-known/oauth-protected-resource/api/v1/access/mcp", "/.well-known/oauth-protected-resource"} {
		code, body := get(path)
		if code != http.StatusOK {
			t.Fatalf("%s: %d", path, code)
		}
		servers, _ := body["authorization_servers"].([]interface{})
		scopes, _ := body["scopes_supported"].([]interface{})
		methods, _ := body["bearer_methods_supported"].([]interface{})
		if body["resource"] != "https://idp.example.test/api/v1/access/mcp" || len(servers) != 1 || servers[0] != "https://idp.example.test" ||
			len(scopes) != 4 || scopes[0] != mcpserver.ScopeAssistRead || scopes[1] != mcpserver.ScopeAssistPrepare || scopes[2] != mcpserver.ScopeOperateRead || scopes[3] != mcpserver.ScopeOperatePropose || len(methods) != 1 || methods[0] != "header" {
			t.Errorf("%s: %v", path, body)
		}
	}
	if code, _ := get("/.well-known/oauth-protected-resource/somewhere/else"); code != http.StatusNotFound {
		t.Errorf("another resource's metadata: %d, want 404", code)
	}
}
