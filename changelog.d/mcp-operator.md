### Added

- MCP: an operator's AI client can use the operator tools — searching applications and groups, rollout status, access plans (`operate:read`) and preparing an access plan for an administrator to approve (`operate:propose`). It needs all three: the person is an operator, the token asks for the scope, and the organization ticked that scope on the client's AI agent (AI Agents → MCP client). Approvals stay in the console; no tool that changes anything itself is offered over MCP.
