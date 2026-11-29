### Added
- **Tokens bound to the MCP endpoint (RFC 8707).** A client asks for one with
  the `resource` parameter; set `MCP_RESOURCE_URL` to the endpoint's public
  address (`https://<host>/api/v1/access/mcp`) to offer it. The token's `aud`
  is the resource alone (`client_id` still names the client). The resource is
  decided at `/oauth/authorize` and rides with the code and every refresh token
  of the chain; a later request may repeat it, never change it. A resource the
  server does not know, or one on client credentials or the device grant, is
  refused with `invalid_target` rather than ignored. The endpoint's protected
  resource metadata (RFC 9728) is at
  `/.well-known/oauth-protected-resource/api/v1/access/mcp`. Migration 269
  adds `resource` to authorization codes and refresh tokens.
