# ADR 0003: stdio transport only in v0.1

Status: accepted (M0)

## Context

MCP defines stdio and Streamable HTTP transports. HTTP adds authentication, session management,
origin validation and network exposure, each a security surface in its own right.

## Decision

v0.1 supports stdio on both sides: the agent launches airlock as a subprocess, and airlock
launches each upstream server as a subprocess.

## Consequences

- No listening sockets. The only peers are the parent process (the agent) and airlock's own
  children (the upstreams).
- Process lifecycle has to be handled carefully: stdout is reserved for JSON-RPC, and every
  process exits when its stdin closes, so no subprocess is orphaned (see `docs/architecture.md`).
- Single host only. Remote MCP servers and shared deployments are out of scope for v0.1.
- The definition of a "session" for approval binding (M2) follows from the transport: with stdio,
  one airlock process serves one client connection.

## Alternatives considered

- **Streamable HTTP now:** needed for remote servers, deferred until the core guarantees (policy,
  approval, audit) are in place and measured.
