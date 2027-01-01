package access

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/openidx/openidx/internal/common/logsafe"
	"github.com/openidx/openidx/internal/common/middleware"
	"github.com/openidx/openidx/internal/common/orgctx"
	"go.uber.org/zap"
)

// MCP / AI-agent gateway (Wave D1). An AI agent authenticates with an
// OpenIDX-issued token; every MCP tool call goes through this gateway, which
// authenticates the agent, checks a per-tool allowlist, forwards to the MCP
// server (a dark Ziti service or a URL), and audits the call. Network-enforced
// agent containment: pure-IdP rivals can gate the token but not the packet.

// MCPServer is a registered MCP server.
type MCPServer struct {
	ID          string    `json:"id"`
	OrgID       string    `json:"org_id,omitempty"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	ZitiService string    `json:"ziti_service,omitempty"`
	UpstreamURL string    `json:"upstream_url,omitempty"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// MCPServerInput is the create payload.
type MCPServerInput struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	ZitiService string `json:"ziti_service,omitempty"`
	UpstreamURL string `json:"upstream_url,omitempty"`
	Enabled     bool   `json:"enabled"`
}

// MCPToolPolicyInput grants a principal access to a tool (or '*').
type MCPToolPolicyInput struct {
	Principal string `json:"principal"` // client:<id> | role:<name>
	Tool      string `json:"tool,omitempty"`
}

// requireMCPOrg resolves the caller's org id, refusing the request when there
// is none.
//
// It used to return the empty string, and the store paired that with an
// OR-empty-string escape hatch on get, list and delete -- so an absent
// organization meant EVERY organization. Nothing reaches it (TenantResolver
// runs in front of these routes and either attaches an organization or aborts),
// but the wildcard contradicts the FORCE RLS belt v168 applies.
func requireMCPOrg(c *gin.Context) (string, bool) {
	org, err := orgctx.From(c.Request.Context())
	if err != nil || org.ID == "" {
		c.JSON(http.StatusForbidden, gin.H{"error": "organization context required"})
		return "", false
	}
	return org.ID, true
}

// --- server + policy store ---

var errMCPServiceNotHeld = errors.New("ziti_service is not one of this organization's overlay services")

// checkMCPZitiService refuses an overlay service the organization does not
// hold: the gateway dials it with the access service's own identity. It is
// asked when a server is saved and again before every dial.
func (s *Service) checkMCPZitiService(ctx context.Context, orgID, name string) error {
	if isPamZitiServiceName(name) {
		return errPamServiceNotProxied
	}
	held, err := s.holdsZitiServiceName(ctx, orgID, name)
	if err != nil {
		return fmt.Errorf("check ziti_service: %w", err)
	}
	if !held {
		return errMCPServiceNotHeld
	}
	return nil
}

func (s *Service) CreateMCPServer(ctx context.Context, orgID string, in *MCPServerInput) (*MCPServer, error) {
	if in.Name == "" {
		return nil, fmt.Errorf("name is required")
	}
	if in.ZitiService == "" && in.UpstreamURL == "" {
		return nil, fmt.Errorf("one of ziti_service or upstream_url is required")
	}
	// A tenantless server is invisible to every scoped read once the belt lands
	// (v168) while still forwarding: registered, live, and off the console.
	// v103's UNIQUE (org_id, name) does not stop two of them sharing a name
	// either, because NULL is distinct from NULL in a unique index.
	if orgID == "" {
		return nil, fmt.Errorf("organization context required")
	}
	if in.ZitiService != "" {
		if err := s.checkMCPZitiService(ctx, orgID, in.ZitiService); err != nil {
			return nil, err
		}
	}
	id := uuid.NewString()
	_, err := s.db.Pool.Exec(ctx, `
        INSERT INTO mcp_servers (id, org_id, name, description, ziti_service, upstream_url, enabled)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		id, orgID, in.Name, mcpNullIfEmpty(in.Description),
		mcpNullIfEmpty(in.ZitiService), mcpNullIfEmpty(in.UpstreamURL), in.Enabled)
	if err != nil {
		return nil, fmt.Errorf("insert mcp server: %w", err)
	}
	return s.getMCPServerByID(ctx, orgID, id)
}

func (s *Service) getMCPServerByID(ctx context.Context, orgID, id string) (*MCPServer, error) {
	row := s.db.Pool.QueryRow(ctx, `
        SELECT id, COALESCE(org_id::text,''), name, COALESCE(description,''),
               COALESCE(ziti_service,''), COALESCE(upstream_url,''), enabled, created_at, updated_at
          FROM mcp_servers WHERE id=$1 AND org_id::text=$2`, id, orgID)
	return scanMCPServer(row)
}

func (s *Service) getMCPServerByName(ctx context.Context, orgID, name string) (*MCPServer, error) {
	row := s.db.Pool.QueryRow(ctx, `
        SELECT id, COALESCE(org_id::text,''), name, COALESCE(description,''),
               COALESCE(ziti_service,''), COALESCE(upstream_url,''), enabled, created_at, updated_at
          FROM mcp_servers WHERE name=$1 AND org_id::text=$2 AND enabled`, name, orgID)
	return scanMCPServer(row)
}

func (s *Service) ListMCPServers(ctx context.Context, orgID string) ([]MCPServer, error) {
	rows, err := s.db.Pool.Query(ctx, `
        SELECT id, COALESCE(org_id::text,''), name, COALESCE(description,''),
               COALESCE(ziti_service,''), COALESCE(upstream_url,''), enabled, created_at, updated_at
          FROM mcp_servers WHERE org_id::text=$1 ORDER BY created_at DESC`, orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MCPServer
	for rows.Next() {
		srv, err := scanMCPServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *srv)
	}
	return out, rows.Err()
}

func (s *Service) DeleteMCPServer(ctx context.Context, orgID, id string) error {
	ct, err := s.db.Pool.Exec(ctx,
		`DELETE FROM mcp_servers WHERE id=$1 AND org_id::text=$2`, id, orgID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return fmt.Errorf("mcp server not found")
	}
	return nil
}

// AddMCPToolPolicy grants a principal one tool (or all of them) on a server.
//
// The server-ownership check is the first thing it does, and it is the point of
// this function: before v168 it took the server id straight from the URL and
// inserted, so a POST naming ANOTHER organization's server wrote an allow rule
// onto their server -- and toolAllowed, which reads the rule, named no
// organization either. Since a principal may be 'role:<name>' and role names
// are not globally unique, one such POST could grant that organization's own
// administrators every tool on a server whose allowlist they had narrowed.
func (s *Service) AddMCPToolPolicy(ctx context.Context, orgID, serverID string, in *MCPToolPolicyInput) error {
	if in.Principal == "" {
		return fmt.Errorf("principal is required")
	}
	if orgID == "" {
		return fmt.Errorf("organization context required")
	}
	if _, err := s.getMCPServerByID(ctx, orgID, serverID); err != nil {
		return fmt.Errorf("mcp server not found in this organization")
	}
	tool := in.Tool
	if tool == "" {
		tool = "*"
	}
	_, err := s.db.Pool.Exec(ctx, `
        INSERT INTO mcp_tool_policies (org_id, server_id, principal, tool)
        VALUES ($1,$2,$3,$4) ON CONFLICT (server_id, principal, tool) DO NOTHING`,
		orgID, serverID, in.Principal, tool)
	return err
}

// toolAllowed reports whether a principal set (the agent client_id + its roles)
// is permitted to invoke tool on serverID. A '*' tool policy is a server-wide
// grant.
func (s *Service) toolAllowed(ctx context.Context, orgID, serverID, clientID string, roles []string, tool string) bool {
	principals := []string{"client:" + clientID}
	for _, r := range roles {
		principals = append(principals, "role:"+r)
	}
	var allowed bool
	if err := s.db.Pool.QueryRow(ctx, `
        SELECT EXISTS (
            SELECT 1 FROM mcp_tool_policies
             WHERE server_id = $1 AND org_id::text = $4 AND principal = ANY($2)
               AND (tool = $3 OR tool = '*'))`,
		serverID, principals, tool, orgID).Scan(&allowed); err != nil {
		return false
	}
	return allowed
}

// --- gateway ---

// handleMCPInvoke is the gateway: POST /api/v1/mcp/:server/tools/:tool.
// The agent's OpenIDX token authenticates it; a per-tool allowlist gates the
// call; the request forwards to the MCP server (dark Ziti service or URL); the
// call is audited.
func (s *Service) handleMCPInvoke(c *gin.Context) {
	serverName := c.Param("server")
	tool := c.Param("tool")

	// 1. Authenticate the agent from its bearer token.
	authHeader := c.GetHeader("Authorization")
	if !strings.HasPrefix(authHeader, "Bearer ") {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "bearer token required"})
		return
	}
	token := strings.TrimPrefix(authHeader, "Bearer ")
	claims, err := middleware.VerifyBearerToken(s.oauthJWKSURL, token)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
		return
	}
	// The server and its allowlist are looked up in the organization this
	// request resolved to, and the token's roles hold in its own; the two
	// have to be the same organization.
	if _, err := middleware.CheckTokenOrg(c, claims); err != nil {
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}
	if middleware.RefuseIfRevoked(c, token, claims) {
		return
	}
	clientID, _ := claims["client_id"].(string)
	subject, _ := claims["sub"].(string)
	roles := claimStrings(claims["roles"])

	// 2. Resolve the MCP server.
	orgID, ok := requireMCPOrg(c)
	if !ok {
		return
	}
	server, err := s.getMCPServerByName(c.Request.Context(), orgID, serverName)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "mcp server not found"})
		return
	}

	// 3. Per-tool allowlist.
	if !s.toolAllowed(c.Request.Context(), orgID, server.ID, clientID, roles, tool) {
		s.auditMCP(c.Request.Context(), clientID, subject, server.Name, tool, "denied")
		c.JSON(http.StatusForbidden, gin.H{"error": "tool not permitted for this agent"})
		return
	}

	// 4. Forward to the MCP server.
	body, _ := io.ReadAll(io.LimitReader(c.Request.Body, 8<<20))

	// 4a. HITL approval gate (PAM C5): sensitive tools wait for a human. When
	// approval is required and not yet granted, gateToolCall writes the 202
	// response and we stop here; the agent retries the identical call once
	// approved.
	proceed, gerr := s.gateToolCall(c.Request.Context(), c, mcpApprovalContext{
		OrgID: orgID, ServerID: server.ID, Server: server.Name,
		Tool: tool, ClientID: clientID, Subject: subject,
	}, roles, body)
	if gerr != nil {
		s.logger.Error("handleMCPInvoke: approval gate failed", zap.Error(gerr))
		c.JSON(http.StatusInternalServerError, gin.H{"error": "approval gate error"})
		return
	}
	if !proceed {
		return
	}

	status, respBody, ferr := s.forwardMCP(c.Request.Context(), server, tool, body)
	if ferr != nil {
		s.auditMCP(c.Request.Context(), clientID, subject, server.Name, tool, "error")
		s.logger.Warn("handleMCPInvoke: forward failed", zap.String("server", server.Name), zap.Error(ferr))
		c.JSON(http.StatusBadGateway, gin.H{"error": "mcp forward failed"})
		return
	}
	s.auditMCP(c.Request.Context(), clientID, subject, server.Name, tool, "allowed")
	c.Data(status, "application/json", respBody)
}

// forwardMCP dials the MCP server (over Ziti when ziti_service is set, else the
// URL) and POSTs the tool invocation.
func (s *Service) forwardMCP(ctx context.Context, server *MCPServer, tool string, body []byte) (int, []byte, error) {
	var client *http.Client
	var target string
	if server.ZitiService != "" {
		if err := s.checkMCPZitiService(ctx, server.OrgID, server.ZitiService); err != nil {
			return 0, nil, err
		}
		zm := s.ziti()
		if zm == nil {
			return 0, nil, fmt.Errorf("overlay not active; cannot reach dark mcp service")
		}
		client = &http.Client{Transport: zm.ZitiTransport(server.ZitiService), Timeout: 30 * time.Second}
		// The Ziti transport dials by service name; the host in the URL is
		// cosmetic. Route to the tool path on the server.
		target = "http://" + server.ZitiService + "/tools/" + tool
	} else {
		client = connectorOutbound().Client(30 * time.Second)
		target = strings.TrimRight(server.UpstreamURL, "/") + "/tools/" + tool
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, out, nil
}

// auditMCP records an MCP tool call in unified_audit_events.
func (s *Service) auditMCP(ctx context.Context, clientID, subject, server, tool, outcome string) {
	details, _ := json.Marshal(map[string]interface{}{
		"client_id": clientID, "server": server, "tool": tool, "outcome": outcome,
	})
	// The tool call belongs to the tenant whose gateway served it. Machine
	// identity (client_id / subject) is not a substitute: two tenants can both
	// run an MCP server, and before v142 each could read the other's tool-call
	// log off the audit page.
	orgID, _ := orgctx.AuditOrgID(ctx)
	// The tool call has already been proxied by the time this runs, so there
	// is nothing to refuse -- but this row is the only record that an AI agent
	// reached a tenant's MCP server and what it invoked, which is the whole
	// point of putting the gateway in front of it. A lost insert is a tool
	// call that, as far as the audit page is concerned, never happened.
	if _, err := s.db.Pool.Exec(ctx, `
        INSERT INTO unified_audit_events (id, org_id, source, event_type, user_id, details, created_at)
        VALUES (gen_random_uuid(), $1, 'mcp', $2, NULLIF($3,'')::uuid, $4, NOW())`,
		orgID, "mcp.tool."+outcome, subject, details); err != nil {
		s.logger.Error("an MCP tool call was served and could not be audited",
			logsafe.String("mcp_server", server), logsafe.String("tool", tool), zap.Error(err))
	}
}

// --- helpers ---

func mcpNullIfEmpty(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

func claimStrings(v interface{}) []string {
	arr, ok := v.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

type mcpRowScanner interface {
	Scan(dest ...interface{}) error
}

func scanMCPServer(row mcpRowScanner) (*MCPServer, error) {
	var m MCPServer
	if err := row.Scan(&m.ID, &m.OrgID, &m.Name, &m.Description,
		&m.ZitiService, &m.UpstreamURL, &m.Enabled, &m.CreatedAt, &m.UpdatedAt); err != nil {
		return nil, err
	}
	return &m, nil
}
