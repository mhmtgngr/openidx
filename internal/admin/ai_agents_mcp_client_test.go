package admin

import (
	"net/http"
	"testing"
)

// An administrator allows an outside AI client to use OpenIDX's MCP endpoint
// by naming its OAuth client on one of the organization's AI agents
// (oauth_client_id, v270). The client must be one of this organization's; one
// client is named by one agent at most; an empty value clears it; and what is
// named is shown back on the agent.
func TestAnAgentNamesItsMCPClient(t *testing.T) {
	f, cleanup := newTenantFixture(t)
	if f == nil {
		t.Skip("no test database")
	}
	defer cleanup()
	defer f.exec(`DELETE FROM oauth_clients WHERE client_id IN ('mcp-desktop-a', 'mcp-desktop-b')`)
	f.exec(`INSERT INTO oauth_clients (client_id, name, type, org_id) VALUES ('mcp-desktop-a', 'Desktop', 'public', $1)`, f.orgA)
	f.exec(`INSERT INTO oauth_clients (client_id, name, type, org_id) VALUES ('mcp-desktop-b', 'Desktop', 'public', $1)`, f.orgB)

	create := func(body map[string]interface{}) (int, string) {
		w := f.call(f.orgA, f.s.handleCreateAIAgent, "POST", "/api/v1/ai-agents", nil, body)
		var out struct {
			Data AIAgent `json:"data"`
		}
		if w.Code == http.StatusCreated {
			decode(t, w, &out)
		}
		return w.Code, out.Data.ID
	}
	update := func(id string, body map[string]interface{}) int {
		return f.call(f.orgA, f.s.handleUpdateAIAgent, "PUT", "/api/v1/ai-agents/x", map[string]string{"id": id}, body).Code
	}
	named := func(id string) string {
		w := f.call(f.orgA, f.s.handleGetAIAgent, "GET", "/api/v1/ai-agents/x", map[string]string{"id": id}, nil)
		var out struct {
			Data AIAgent `json:"data"`
		}
		decode(t, w, &out)
		if out.Data.OAuthClientID == nil {
			return ""
		}
		return *out.Data.OAuthClientID
	}

	code, first := create(map[string]interface{}{"name": "desktop", "oauth_client_id": "mcp-desktop-a"})
	if code != http.StatusCreated {
		t.Fatalf("create naming a client: %d", code)
	}
	if got := named(first); got != "mcp-desktop-a" {
		t.Errorf("the agent names %q, want mcp-desktop-a", got)
	}
	w := f.call(f.orgA, f.s.handleListAIAgents, "GET", "/api/v1/ai-agents", nil, nil)
	var list struct {
		Data []AIAgent `json:"data"`
	}
	decode(t, w, &list)
	if len(list.Data) != 1 || list.Data[0].OAuthClientID == nil || *list.Data[0].OAuthClientID != "mcp-desktop-a" {
		t.Errorf("the list does not show the client: %+v", list.Data)
	}

	if code, _ := create(map[string]interface{}{"name": "second", "oauth_client_id": "mcp-desktop-a"}); code != http.StatusConflict {
		t.Errorf("a second agent naming the same client: %d, want 409", code)
	}
	if code, _ := create(map[string]interface{}{"name": "foreign", "oauth_client_id": "mcp-desktop-b"}); code != http.StatusBadRequest {
		t.Errorf("another organization's client: %d, want 400", code)
	}
	if code, _ := create(map[string]interface{}{"name": "unknown", "oauth_client_id": "no-such-client"}); code != http.StatusBadRequest {
		t.Errorf("a client that does not exist: %d, want 400", code)
	}

	code, second := create(map[string]interface{}{"name": "plain"})
	if code != http.StatusCreated || named(second) != "" {
		t.Fatalf("an agent naming no client: %d %q", code, named(second))
	}
	if code := update(second, map[string]interface{}{"oauth_client_id": "mcp-desktop-a"}); code != http.StatusConflict {
		t.Errorf("updating to a client another agent names: %d, want 409", code)
	}
	if code := update(second, map[string]interface{}{"oauth_client_id": "mcp-desktop-b"}); code != http.StatusBadRequest {
		t.Errorf("updating to another organization's client: %d, want 400", code)
	}
	if code := update(first, map[string]interface{}{"oauth_client_id": ""}); code != http.StatusOK || named(first) != "" {
		t.Errorf("clearing: %d, the agent names %q", code, named(first))
	}
	if code := update(second, map[string]interface{}{"oauth_client_id": "mcp-desktop-a"}); code != http.StatusOK || named(second) != "mcp-desktop-a" {
		t.Errorf("naming a free client: %d, the agent names %q", code, named(second))
	}
}
