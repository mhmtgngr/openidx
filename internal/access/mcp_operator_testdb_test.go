package access

import (
	"context"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"
	goredis "github.com/redis/go-redis/v9"

	"github.com/openidx/openidx/internal/common/config"
	"github.com/openidx/openidx/internal/common/database"
	"github.com/openidx/openidx/internal/common/orgctx"
	"github.com/openidx/openidx/internal/mcpserver"
)

// An operator's outside client gets the operator tools only when three
// things hold at once: the person is an operator, the token carries the
// operate scope, and the organization gave the client that scope on its AI
// agent. operate:read is the operator read tools; operate:propose adds the
// tools that store a proposal for a person to approve in the console. No
// tool that changes anything itself is ever offered.
func TestMCPOperatorTools(t *testing.T) {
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
	exec(`INSERT INTO ai_agents (org_id, name, agent_type, status, oauth_client_id) VALUES ($1, 'Ops assistant', 'assistant', 'active', $2)`,
		assistOrgA, mcpTestClient)
	agentScopes := func(scopes string) {
		exec(`UPDATE ai_agents SET allowed_scopes = $1::text[] WHERE org_id = $2 AND oauth_client_id = $3`, scopes, assistOrgA, mcpTestClient)
	}
	token := func(roles []interface{}, scopes string) string {
		return mcpBearer(t, func(c jwt.MapClaims) {
			c["roles"] = roles
			c["scope"] = "openid " + mcpserver.ScopeAssistRead + " " + scopes
		})
	}
	admin := []interface{}{"admin"}
	listed := func(tok string) map[string]bool {
		_, out := mcpCallRaw(s, tok, "tools/list", "", nil, nil)
		got := map[string]bool{}
		res, _ := out["result"].(map[string]any)
		tools, _ := res["tools"].([]any)
		for _, raw := range tools {
			tool := raw.(map[string]any)
			name := tool["name"].(string)
			got[name] = true
			if ann, _ := tool["annotations"].(map[string]any); name == "plan_open_access" && ann["readOnlyHint"] != false {
				t.Errorf("plan_open_access is marked read-only")
			}
		}
		return got
	}
	operatorRead := []string{"rollout_status", "search_applications", "search_groups", "list_access_plans", "recent_automatic_actions"}
	callIsError := func(tok, name string) bool {
		_, out := mcpCallRaw(s, tok, "tools/call", name, map[string]any{"arguments": map[string]any{}}, nil)
		res, _ := out["result"].(map[string]any)
		return res["isError"] == true
	}

	t.Run("TheScopeAloneIsNotEnough", func(t *testing.T) {
		agentScopes("{}")
		tok := token(admin, mcpserver.ScopeOperateRead+" "+mcpserver.ScopeOperatePropose)
		got := listed(tok)
		for _, n := range operatorRead {
			if got[n] {
				t.Errorf("%s offered though the organization did not give the client operate:read", n)
			}
		}
		if !callIsError(tok, "search_groups") {
			t.Errorf("an operator tool ran without the organization's say-so")
		}
	})

	t.Run("WithTheOrganizationsSaySoTheOperatorReads", func(t *testing.T) {
		agentScopes("{" + mcpserver.ScopeOperateRead + "}")
		tok := token(admin, mcpserver.ScopeOperateRead+" "+mcpserver.ScopeOperatePropose)
		got := listed(tok)
		for _, n := range operatorRead {
			if !got[n] {
				t.Errorf("%s missing from %v", n, got)
			}
		}
		if got["plan_open_access"] {
			t.Errorf("a proposal tool without operate:propose on the agent")
		}
		if callIsError(tok, "search_groups") {
			t.Errorf("search_groups refused for an allowed operator")
		}
		if !callIsError(tok, "plan_open_access") {
			t.Errorf("plan_open_access ran without operate:propose")
		}
	})

	t.Run("ProposingNeedsItsOwnScope", func(t *testing.T) {
		agentScopes("{" + mcpserver.ScopeOperateRead + "," + mcpserver.ScopeOperatePropose + "}")
		if got := listed(token(admin, mcpserver.ScopeOperateRead+" "+mcpserver.ScopeOperatePropose)); !got["plan_open_access"] {
			t.Errorf("plan_open_access missing with both scopes: %v", got)
		}
		if got := listed(token(admin, mcpserver.ScopeOperateRead)); got["plan_open_access"] {
			t.Errorf("plan_open_access offered to a token without operate:propose")
		}
		if got := listed(token(admin, mcpserver.ScopeOperatePropose)); got["rollout_status"] || got["plan_open_access"] {
			t.Errorf("operate:propose without operate:read: %v", got)
		}
	})

	t.Run("APersonWhoIsNoOperatorGetsNone", func(t *testing.T) {
		tok := token([]interface{}{"user"}, mcpserver.ScopeOperateRead+" "+mcpserver.ScopeOperatePropose)
		got := listed(tok)
		for _, n := range append(operatorRead, "plan_open_access") {
			if got[n] {
				t.Errorf("%s offered to someone who is no operator", n)
			}
		}
	})

	t.Run("NothingThatChangesAnythingItself", func(t *testing.T) {
		got := listed(token(admin, mcpserver.ScopeOperateRead+" "+mcpserver.ScopeOperatePropose))
		for name := range got {
			if name == "restart_tunnel" || name == "rollout_pause" || name == "rollout_advance" {
				t.Errorf("%s is offered over MCP", name)
			}
		}
	})
}
