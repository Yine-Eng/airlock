# ADR 0001: A standalone proxy, not SDK middleware

Status: accepted (M0)

## Context

Guardrails for agent tool calls can live in three places: inside the agent framework (a hook
before each tool call), inside each MCP server (middleware in the server SDK), or between them (a
proxy that speaks MCP on both sides).

## Decision

airlock is a separate process that acts as an MCP server toward the agent and as an MCP client
toward each upstream server.

## Consequences

- The enforcement point is outside the agent's process. A prompt-injected or misconfigured agent
  cannot skip the check by calling the tool through a different code path, provided it can only
  reach upstream servers through airlock.
- Works with any MCP client and any MCP server without modifying either, including servers
  airlock's operator did not write.
- One place to read policy, approvals and the audit log across all upstream servers.
- Costs: an extra hop (latency is measured in M4), and airlock must faithfully relay protocol
  features it does not inspect. v0.1 relays tools only.
- The guarantee depends on deployment: if the agent can also reach the upstream directly, airlock
  is bypassed. This is a stated assumption, not something airlock can enforce.

## Alternatives considered

- **Agent-framework hook.** Simple, but runs in the agent's process and is specific to one
  framework.
- **Server-side middleware.** Strong placement, but requires changing every server and gives no
  cross-server view.
