### Added
- **MCP protocol core (`internal/mcpserver`), not yet mounted.** The Streamable
  HTTP transport of MCP 2026-07-28: one POST endpoint, no initialize and no
  session (GET and DELETE answer 405), `server/discover`, `tools/list` (with
  `readOnlyHint`) and `tools/call`. Every request's `MCP-Protocol-Version`,
  `Mcp-Method` and `Mcp-Name` (plain or `=?base64?…?=`) must match its body and
  `_meta`, or it is refused with 400 / -32020; an unsupported version gets
  -32022 with the supported list; a foreign browser Origin gets 403; batches,
  responses from the client and bodies over 64 KiB are refused. The server holds
  no authority: the caller binds the tools and their execution to the
  authenticated person. Mounting it behind OAuth with protected-resource
  metadata and audience-bound tokens is the next step.
