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
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/mcpserver"
	"github.com/openidx/openidx/internal/revocation"
)

// mcpStream sends one request that may be answered as an event stream and
// returns the content type and the raw body.
func mcpStream(s *Service, bearer, rpcMethod, name string, params map[string]any) (string, string) {
	meta := map[string]any{"io.modelcontextprotocol/protocolVersion": mcpserver.ProtocolVersion}
	if pm, ok := params["_meta"].(map[string]any); ok {
		for k, v := range pm {
			meta[k] = v
		}
	}
	if params == nil {
		params = map[string]any{}
	}
	params["_meta"] = meta
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 11, "method": rpcMethod, "params": params})
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req := httptest.NewRequest(http.MethodPost, mcpserver.EndpointPath, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcpserver.ProtocolVersion)
	req.Header.Set("Mcp-Method", rpcMethod)
	if name != "" {
		req.Header.Set("Mcp-Name", name)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	c.Request = req.WithContext(orgctx.With(req.Context(), orgctx.Org{ID: assistOrgA}))
	s.handleMCPEndpoint(c)
	return w.Header().Get("Content-Type"), w.Body.String()
}

func streamMessages(t *testing.T, body string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(body, "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			var m map[string]any
			if err := json.Unmarshal([]byte(data), &m); err != nil {
				t.Fatalf("bad event %q", data)
			}
			out = append(out, m)
		}
	}
	return out
}

// The person's map, access and devices are resources an allowed client can
// read and listen to: told when a request is decided or a card confirmed,
// for as long as its token, its allowance and the assistant last.
func TestMCPResourcesAndListening(t *testing.T) {
	s, cleanup := newAssistService(t)
	defer cleanup()
	s.oauthJWKSURL = bearerJWKS(t)
	s.config = &config.Config{MCPResourceURL: mcpTestResource, AssistConnect: "on"}
	mini := miniredis.RunT(t)
	s.redis = &database.RedisClient{Client: goredis.NewClient(&goredis.Options{Addr: mini.Addr()})}
	ctx := orgctx.WithBypassRLS(context.Background())
	exec := func(q string, args ...interface{}) {
		t.Helper()
		if _, err := s.db.Pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("(%s): %v", q, err)
		}
	}
	exec(`INSERT INTO ai_agents (org_id, name, agent_type, status, oauth_client_id) VALUES ($1, 'Desktop assistant', 'assistant', 'active', $2)`,
		assistOrgA, mcpTestClient)
	savedPoll, savedFor := mcpPollEvery, mcpListenFor
	// A round of a listen gets one interval to ask the database whether the
	// caller may still listen, and a round that runs out ends the listen. The
	// interval has to leave room for that under the race detector.
	mcpPollEvery, mcpListenFor = 500*time.Millisecond, 3*time.Second
	defer func() { mcpPollEvery, mcpListenFor = savedPoll, savedFor }()

	bearer := mcpBearer(t, func(c jwt.MapClaims) {
		c["scope"] = "openid " + mcpserver.ScopeAssistRead + " " + mcpserver.ScopeAssistPrepare
	})
	read := func(t *testing.T, tok, uri string) (string, map[string]any) {
		t.Helper()
		_, out := mcpCallRaw(s, tok, "resources/read", uri, map[string]any{"uri": uri}, nil)
		res, _ := out["result"].(map[string]any)
		if res == nil {
			return "", out
		}
		return res["contents"].([]any)[0].(map[string]any)["text"].(string), out
	}

	t.Run("TheResourcesAreThePersonsOwn", func(t *testing.T) {
		_, out := mcpCallRaw(s, bearer, "resources/list", "", nil, nil)
		got := map[string]bool{}
		for _, r := range out["result"].(map[string]any)["resources"].([]any) {
			got[r.(map[string]any)["uri"].(string)] = true
		}
		for _, uri := range []string{"openidx://my/map", "openidx://my/entitlements", "openidx://my/devices"} {
			if !got[uri] {
				t.Errorf("%s missing from %v", uri, got)
			}
		}
		_, out = mcpCallRaw(s, bearer, "resources/templates/list", "", nil, nil)
		tpl := out["result"].(map[string]any)["resourceTemplates"].([]any)
		if len(tpl) != 1 || tpl[0].(map[string]any)["uriTemplate"] != "openidx://my/cards/{id}" {
			t.Errorf("templates = %v", tpl)
		}
		text, out := read(t, bearer, "openidx://my/map")
		if !strings.Contains(text, "PRTG Server 1") || strings.Contains(text, "Secret Server") || strings.Contains(text, "Other Org Server") {
			t.Errorf("map = %s %v", text, out)
		}
		if text, out := read(t, bearer, "openidx://my/entitlements"); !strings.Contains(text, "PRTG Server 1") {
			t.Errorf("entitlements = %s %v", text, out)
		}
		if text, out := read(t, bearer, "openidx://my/devices"); out["error"] != nil || strings.Contains(text, "last_report_at") {
			t.Errorf("devices = %s %v", text, out)
		}
		if _, out := read(t, bearer, "openidx://other/thing"); errCode(out) != -32602 {
			t.Errorf("an unknown resource: %v", out)
		}
	})

	t.Run("ACardIsReadableOnlyByItsClient", func(t *testing.T) {
		_, out := mcpCallRaw(s, bearer, "tools/call", "offer_connect", map[string]any{"arguments": map[string]any{"target": "pam:" + entGranted}}, mcpURLCaps)
		id := out["result"].(map[string]any)["requestState"].(string)
		text, out := read(t, bearer, "openidx://my/cards/"+id)
		if !strings.Contains(text, `"status":"offered"`) || !strings.Contains(text, "PRTG Server 1") {
			t.Errorf("own card = %s %v", text, out)
		}
		exec(`INSERT INTO ai_agents (org_id, name, agent_type, status, oauth_client_id) VALUES ($1, 'Other', 'assistant', 'active', 'other-client')`, assistOrgA)
		other := mcpBearer(t, func(c jwt.MapClaims) { c["client_id"] = "other-client" })
		if _, out := read(t, other, "openidx://my/cards/"+id); errCode(out) != -32602 {
			t.Errorf("another client reads the card: %v", out)
		}
		if _, out := read(t, bearer, "openidx://my/cards/not-a-uuid"); errCode(out) != -32602 {
			t.Errorf("a malformed card: %v", out)
		}
	})

	t.Run("AListenerHearsWhenTheCardIsConfirmed", func(t *testing.T) {
		_, out := mcpCallRaw(s, bearer, "tools/call", "offer_connect", map[string]any{"arguments": map[string]any{"target": "pam:" + entGranted}}, mcpURLCaps)
		id := out["result"].(map[string]any)["requestState"].(string)
		uri := "openidx://my/cards/" + id
		go func() {
			time.Sleep(700 * time.Millisecond)
			_, _ = s.db.Pool.Exec(ctx, `UPDATE agentic_intents SET status = 'used', used_at = NOW() WHERE id = $1`, id)
		}()
		ctype, body := mcpStream(s, bearer, "subscriptions/listen", "", map[string]any{
			"notifications": map[string]any{"resourceSubscriptions": []string{uri, "openidx://my/cards/00000000-0000-0000-0000-000000000000"}}})
		if ctype != "text/event-stream" {
			t.Fatalf("listen: %q %s", ctype, body)
		}
		msgs := streamMessages(t, body)
		agreed := msgs[0]["params"].(map[string]any)["notifications"].(map[string]any)["resourceSubscriptions"].([]any)
		if len(agreed) != 1 || agreed[0] != uri {
			t.Errorf("agreed = %v", agreed)
		}
		updated := false
		for _, m := range msgs {
			if m["method"] == "notifications/resources/updated" && m["params"].(map[string]any)["uri"] == uri {
				updated = true
			}
		}
		if !updated {
			t.Errorf("no update for the confirmed card: %v", msgs)
		}
	})

	t.Run("AListenEndsWhenTheTokenIsRevoked", func(t *testing.T) {
		tok := mcpBearer(t, func(c jwt.MapClaims) {
			c["sub"] = assistOther
			c["scope"] = "openid " + mcpserver.ScopeAssistRead
		})
		mcpListenFor = 10 * time.Second
		defer func() { mcpListenFor = 3 * time.Second }()
		go func() {
			time.Sleep(700 * time.Millisecond)
			_ = revocation.RevokeUserTokens(context.Background(), s.redis.RevocationDB(), assistOther)
		}()
		start := time.Now()
		_, body := mcpStream(s, tok, "subscriptions/listen", "", map[string]any{
			"notifications": map[string]any{"resourceSubscriptions": []string{"openidx://my/map"}}})
		if time.Since(start) > 6*time.Second {
			t.Fatalf("the listen outlived the revocation")
		}
		msgs := streamMessages(t, body)
		if last := msgs[len(msgs)-1]; last["method"] != "notifications/cancelled" {
			t.Errorf("last = %v", last)
		}
	})

	t.Run("ThePersonListensTwiceAtMost", func(t *testing.T) {
		var l mcpListenLimiter
		r1, ok1 := l.begin(assistUser)
		_, ok2 := l.begin(assistUser)
		_, ok3 := l.begin(assistUser)
		if !ok1 || !ok2 || ok3 {
			t.Fatalf("limits: %v %v %v", ok1, ok2, ok3)
		}
		r1()
		if _, ok := l.begin(assistUser); !ok {
			t.Errorf("a released listen is not given back")
		}
		if _, ok := l.begin(assistOther); !ok {
			t.Errorf("one person's listens count against another")
		}
	})

	t.Run("UnderTheKillSwitchNothingIsRead", func(t *testing.T) {
		exec(`INSERT INTO org_agentic_settings (org_id, kill_switch) VALUES ($1, true)
		      ON CONFLICT (org_id) DO UPDATE SET kill_switch = true`, assistOrgA)
		defer exec(`UPDATE org_agentic_settings SET kill_switch = false WHERE org_id = $1`, assistOrgA)
		if _, out := read(t, bearer, "openidx://my/map"); errCode(out) != -32602 {
			t.Errorf("map under the kill switch: %v", out)
		}
	})

	t.Run("AToolCallReportsItsProgress", func(t *testing.T) {
		ctype, body := mcpStream(s, bearer, "tools/call", "find_my_destinations", map[string]any{
			"name": "find_my_destinations", "arguments": map[string]any{"query": "prtg"},
			"_meta": map[string]any{"progressToken": "p-1"}})
		if ctype != "text/event-stream" {
			t.Fatalf("tools/call with a progress token: %q %s", ctype, body)
		}
		msgs := streamMessages(t, body)
		if len(msgs) < 2 || msgs[0]["method"] != "notifications/progress" || msgs[len(msgs)-1]["id"] != float64(11) {
			t.Errorf("messages = %v", msgs)
		}
	})
}

func errCode(out map[string]any) float64 {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return c
}
