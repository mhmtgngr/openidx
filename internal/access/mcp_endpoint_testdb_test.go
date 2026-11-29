package access

import (
	"bytes"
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
	goredis "github.com/redis/go-redis/v9"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/mcpserver"
	"github.com/openidx/openidx/internal/revocation"
)

const (
	mcpTestResource = "https://idp.example.test/api/v1/access/mcp"
	mcpTestClient   = "desktop-assistant"
	mcpTestMetadata = "https://idp.example.test/.well-known/oauth-protected-resource/api/v1/access/mcp"
)

// mcpBearer signs an access token for the MCP endpoint, held by client for
// assistUser in assistOrgA; edit changes its claims before it is signed.
func mcpBearer(t *testing.T, edit func(jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": assistUser, "client_id": mcpTestClient, "aud": mcpTestResource,
		"scope": "openid " + mcpserver.ScopeAssistRead, "roles": []interface{}{"user"},
		middleware.OrgIDClaim: assistOrgA, "exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Add(-time.Minute).Unix(),
	}
	if edit != nil {
		edit(claims)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = bearerKid
	tok.Header["typ"] = middleware.AccessTokenType
	signed, err := tok.SignedString(bearerKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signed
}

// mcpCall sends one MCP request with the request-metadata headers this
// protocol version requires and returns the status, the headers and the body.
func mcpCall(s *Service, method, bearer, rpcMethod, toolName string, args any) (int, http.Header, map[string]any) {
	return mcpCallIn(s, assistOrgA, method, bearer, rpcMethod, toolName, args)
}

// mcpCallIn is mcpCall for a request resolved to org ("" for none).
func mcpCallIn(s *Service, org, method, bearer, rpcMethod, toolName string, args any) (int, http.Header, map[string]any) {
	params := map[string]any{"_meta": map[string]any{"io.modelcontextprotocol/protocolVersion": mcpserver.ProtocolVersion}}
	if toolName != "" {
		params["name"] = toolName
		params["arguments"] = args
	}
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": rpcMethod, "params": params})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(method, mcpserver.EndpointPath, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", mcpserver.ProtocolVersion)
	req.Header.Set("Mcp-Method", rpcMethod)
	if toolName != "" {
		req.Header.Set("Mcp-Name", toolName)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	c.Request = req
	if org != "" {
		c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: org}))
	}
	s.handleMCPEndpoint(c)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, w.Header(), out
}

// OpenIDX's MCP endpoint (2026-07-28) serves an outside AI client the person's
// own read tools, and nothing else, and only when:
//
//   - MCP is offered at all (MCP_RESOURCE_URL);
//   - the token was minted for this endpoint (aud is the resource, RFC 8707),
//     in this organization, and carries assist:read;
//   - the organization allows the client: an active ai_agents row names it.
//
// A request without a usable token is told where the protected resource
// metadata is (RFC 9728), so a client can find the authorization server.
func TestTheMCPEndpoint(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	s.oauthJWKSURL = bearerJWKS(t)
	s.config = &config.Config{}
	mini := miniredis.RunT(t)
	s.redis = &database.RedisClient{Client: goredis.NewClient(&goredis.Options{Addr: mini.Addr()})}
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}

	t.Run("NotOfferedWithoutAResource", func(t *testing.T) {
		if code, _, _ := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/list", "", nil); code != http.StatusNotFound {
			t.Errorf("no MCP_RESOURCE_URL: %d, want 404", code)
		}
	})
	s.config.MCPResourceURL = mcpTestResource

	challenge := func(t *testing.T, h http.Header, want ...string) {
		t.Helper()
		got := h.Get("WWW-Authenticate")
		if !strings.HasPrefix(got, "Bearer ") || !strings.Contains(got, `resource_metadata="`+mcpTestMetadata+`"`) {
			t.Errorf("WWW-Authenticate = %q, want a Bearer challenge naming the metadata", got)
		}
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("WWW-Authenticate = %q, want it to hold %s", got, w)
			}
		}
	}

	t.Run("NoTokenIsToldWhereTheMetadataIs", func(t *testing.T) {
		code, h, _ := mcpCall(s, http.MethodPost, "", "tools/list", "", nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("no token: %d, want 401", code)
		}
		challenge(t, h)
	})

	t.Run("ATokenNotForThisEndpointIsRefused", func(t *testing.T) {
		for name, edit := range map[string]func(jwt.MapClaims){
			"minted for the client":   func(c jwt.MapClaims) { c["aud"] = mcpTestClient },
			"minted for elsewhere":    func(c jwt.MapClaims) { c["aud"] = "https://elsewhere.example.test/mcp" },
			"with no audience":        func(c jwt.MapClaims) { delete(c, "aud") },
			"expired":                 func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Minute).Unix() },
			"with no person":          func(c jwt.MapClaims) { delete(c, "sub") },
			"with no client":          func(c jwt.MapClaims) { delete(c, "client_id") },
			"an audience list naming": func(c jwt.MapClaims) { c["aud"] = []interface{}{mcpTestClient} },
		} {
			code, h, _ := mcpCall(s, http.MethodPost, mcpBearer(t, edit), "tools/list", "", nil)
			if code != http.StatusUnauthorized {
				t.Errorf("a token %s: %d, want 401", name, code)
				continue
			}
			challenge(t, h, `error="invalid_token"`)
		}
		if code, _, _ := mcpCall(s, http.MethodPost, "not-a-jwt", "tools/list", "", nil); code != http.StatusUnauthorized {
			t.Errorf("garbage: %d, want 401", code)
		}
	})

	t.Run("AnotherOrganizationsTokenIsRefused", func(t *testing.T) {
		code, _, _ := mcpCall(s, http.MethodPost, mcpBearer(t, func(c jwt.MapClaims) { c[middleware.OrgIDClaim] = assistOrgB }), "tools/list", "", nil)
		if code != http.StatusForbidden {
			t.Errorf("a token of another organization: %d, want 403", code)
		}
		// A platform administrator's token is held to its own organization
		// here too, and a request that resolved to none is refused.
		admin := mcpBearer(t, func(c jwt.MapClaims) { c["roles"] = []interface{}{"super_admin"} })
		if code, _, _ := mcpCallIn(s, assistOrgB, http.MethodPost, admin, "tools/list", "", nil); code != http.StatusForbidden {
			t.Errorf("a platform administrator's token in another organization: %d, want 403", code)
		}
		if code, _, _ := mcpCallIn(s, "", http.MethodPost, mcpBearer(t, nil), "tools/list", "", nil); code != http.StatusForbidden {
			t.Errorf("a request in no organization: %d, want 403", code)
		}
	})

	t.Run("WithoutTheScopeTheClientIsToldWhichOne", func(t *testing.T) {
		code, h, _ := mcpCall(s, http.MethodPost, mcpBearer(t, func(c jwt.MapClaims) { c["scope"] = "openid" }), "tools/list", "", nil)
		if code != http.StatusForbidden {
			t.Fatalf("no assist:read: %d, want 403", code)
		}
		challenge(t, h, `error="insufficient_scope"`, `scope="`+mcpserver.ScopeAssistRead+`"`)
	})

	t.Run("AClientTheOrganizationHasNotAllowedIsRefused", func(t *testing.T) {
		if code, _, body := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/list", "", nil); code != http.StatusForbidden {
			t.Errorf("no ai_agents row: %d %v, want 403", code, body)
		}
		exec(`INSERT INTO ai_agents (org_id, name, agent_type, status, oauth_client_id) VALUES ($1, 'other org desktop', 'assistant', 'active', $2)`, assistOrgB, mcpTestClient)
		if code, _, _ := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/list", "", nil); code != http.StatusForbidden {
			t.Errorf("allowed only in another organization: %d, want 403", code)
		}
		exec(`INSERT INTO ai_agents (org_id, name, agent_type, status, oauth_client_id) VALUES ($1, 'desktop', 'assistant', 'suspended', $2)`, assistOrgA, mcpTestClient)
		if code, _, _ := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/list", "", nil); code != http.StatusForbidden {
			t.Errorf("a suspended agent: %d, want 403", code)
		}
		exec(`UPDATE ai_agents SET status = 'active' WHERE org_id = $1 AND oauth_client_id = $2`, assistOrgA, mcpTestClient)
	})

	t.Run("AnAllowedClientSeesTheReadToolsOnly", func(t *testing.T) {
		code, _, body := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/list", "", nil)
		if code != http.StatusOK {
			t.Fatalf("tools/list: %d %v", code, body)
		}
		result, _ := body["result"].(map[string]any)
		tools, _ := result["tools"].([]any)
		got := map[string]bool{}
		for _, raw := range tools {
			tool := raw.(map[string]any)
			got[tool["name"].(string)] = true
			if ann, _ := tool["annotations"].(map[string]any); ann["readOnlyHint"] != true {
				t.Errorf("%v is not marked read-only", tool["name"])
			}
		}
		want := []string{"diagnose_my_device", "explain_my_access", "find_my_destinations", "list_my_devices", "my_entitlements"}
		if len(got) != len(want) {
			t.Errorf("tools = %v, want %v", got, want)
		}
		for _, n := range want {
			if !got[n] {
				t.Errorf("%s is missing from %v", n, got)
			}
		}
	})

	t.Run("ACallReadsThePersonsOwnMap", func(t *testing.T) {
		code, _, body := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/call", "find_my_destinations", map[string]any{"query": "prtg"})
		result, _ := body["result"].(map[string]any)
		content, _ := result["content"].([]any)
		if code != http.StatusOK || result["isError"] != false || len(content) != 1 {
			t.Fatalf("tools/call: %d %v", code, body)
		}
		text, _ := content[0].(map[string]any)["text"].(string)
		if !strings.HasPrefix(text, `<untrusted_data tool="find_my_destinations">`) || !strings.Contains(text, "PRTG Server 1") {
			t.Errorf("the answer is not the person's fenced map: %s", text)
		}
		if strings.Contains(text, "Secret Server") || strings.Contains(text, "Other Org Server") {
			t.Errorf("the answer shows a place the person may not see: %s", text)
		}
	})

	t.Run("ACardToolIsNotThere", func(t *testing.T) {
		for _, name := range []string{"offer_connect", "offer_access_request", "offer_app_request", "restart_tunnel"} {
			code, _, body := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/call", name, map[string]any{"target": "pam:" + entGranted})
			result, _ := body["result"].(map[string]any)
			if code != http.StatusOK || result["isError"] != true {
				t.Errorf("%s: %d %v, want a refusal", name, code, body)
			}
		}
	})

	t.Run("AnOperatorsTokenGetsNoMore", func(t *testing.T) {
		code, _, body := mcpCall(s, http.MethodPost, mcpBearer(t, func(c jwt.MapClaims) { c["roles"] = []interface{}{"admin"} }), "tools/list", "", nil)
		result, _ := body["result"].(map[string]any)
		if tools, _ := result["tools"].([]any); code != http.StatusOK || len(tools) != 5 {
			t.Errorf("an administrator's token: %d, %d tools, want the same five", code, len(tools))
		}
	})

	t.Run("TheKillSwitchStopsEveryTool", func(t *testing.T) {
		exec(`INSERT INTO org_agentic_settings (org_id, kill_switch) VALUES ($1, true)
		      ON CONFLICT (org_id) DO UPDATE SET kill_switch = true`, assistOrgA)
		defer exec(`UPDATE org_agentic_settings SET kill_switch = false WHERE org_id = $1`, assistOrgA)
		code, _, body := mcpCall(s, http.MethodPost, mcpBearer(t, nil), "tools/call", "find_my_destinations", map[string]any{"query": "prtg"})
		result, _ := body["result"].(map[string]any)
		if code != http.StatusOK || result["isError"] != true {
			t.Errorf("a call under the kill switch: %d %v, want a refusal", code, body)
		}
	})

	t.Run("ARevokedTokenIsRefused", func(t *testing.T) {
		tok := mcpBearer(t, nil)
		if code, _, _ := mcpCall(s, http.MethodPost, tok, "tools/list", "", nil); code != http.StatusOK {
			t.Fatalf("before the revocation: %d", code)
		}
		if err := revocation.RevokeUserTokens(context.Background(), s.redis.RevocationDB(), assistUser); err != nil {
			t.Fatal(err)
		}
		code, h, _ := mcpCall(s, http.MethodPost, tok, "tools/list", "", nil)
		if code != http.StatusUnauthorized {
			t.Fatalf("after signing out everywhere: %d, want 401", code)
		}
		challenge(t, h, `error="invalid_token"`)
		// With nothing to check revocation against, nothing is served.
		saved := s.redis
		s.redis = nil
		defer func() { s.redis = saved }()
		if code, _, _ := mcpCall(s, http.MethodPost, mcpBearer(t, func(c jwt.MapClaims) { c["iat"] = time.Now().Add(time.Minute).Unix() }), "tools/list", "", nil); code != http.StatusServiceUnavailable {
			t.Errorf("no revocation store: %d, want 503", code)
		}
	})

	t.Run("OnlyPOST", func(t *testing.T) {
		if code, _, _ := mcpCall(s, http.MethodGet, mcpBearer(t, nil), "tools/list", "", nil); code != http.StatusMethodNotAllowed {
			t.Errorf("GET: %d, want 405", code)
		}
	})
}
