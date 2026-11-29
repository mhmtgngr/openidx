package migrations

// Migration 270: the MCP client allowlist.
//
// An organization allows an outside AI client to use OpenIDX's MCP endpoint
// for its people by naming the client's OAuth client_id on one of its
// ai_agents. With none named (the default) no client is allowed. The agent's
// status is the switch: only an active one is honoured, so suspending it
// stops the client at its next call. One agent per client per organization.

var mcpClientAllowlistUp = `-- Migration 270: the MCP client allowlist.
ALTER TABLE ai_agents ADD COLUMN IF NOT EXISTS oauth_client_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_ai_agents_org_oauth_client
    ON ai_agents (org_id, oauth_client_id) WHERE oauth_client_id IS NOT NULL;
`

var mcpClientAllowlistDown = `-- Rollback migration 270.
DROP INDEX IF EXISTS idx_ai_agents_org_oauth_client;
ALTER TABLE ai_agents DROP COLUMN IF EXISTS oauth_client_id;
`
