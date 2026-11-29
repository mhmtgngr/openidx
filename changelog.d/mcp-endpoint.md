### Added
- **OpenIDX's own MCP endpoint, `POST /api/v1/access/mcp` (MCP 2026-07-28).**
  An outside AI client (a desktop assistant, say) acting for one person gets
  the connect assistant's read tools: `find_my_destinations`,
  `explain_my_access`, `my_entitlements`, `diagnose_my_device` and
  `list_my_devices`. Nothing it can call opens, requests or changes anything.
  It takes only a token minted for it (`aud` is `MCP_RESOURCE_URL`), which
  never carries API access and so is refused by every other OpenIDX API; the
  token needs `assist:read`, and the organization must allow the client: an
  active AI agent whose `oauth_client_id` is the client's (migration 270; none
  by default). Without a usable token it answers 401 with
  `WWW-Authenticate: Bearer resource_metadata="…"` (RFC 9728). The person's
  role adds no operator tools; the token's organization must be the
  request's exactly (no platform-administrator crossing), and a revoked token
  (sign out everywhere, deprovisioning, the kill switch, `/oauth/revoke`) is
  refused at its next call; the organization's assistant mode, kill switch
  and redaction apply, and every call is audited with the acting client. The
  edge seeds the path in `off` and `tier2`. 404 unless `MCP_RESOURCE_URL` is
  set.
- **Allow an MCP client from the AI Agents page.** An agent's detail panel
  names the OAuth client it allows to use the MCP endpoint, or says none is
  allowed; `oauth_client_id` on create and update of
  `/api/v1/ai-agents` (a client of this organization, at most one agent per
  client: 400 and 409 otherwise; empty clears it).
