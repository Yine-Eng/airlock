# ADR 0002: Plain Java 21, no application framework or database in v0.1

Status: accepted (M0)

## Context

airlock's value rests on its request path being easy to audit: a reviewer should be able to read
every line between a `tools/call` arriving and the call being forwarded. The MCP Java SDK already
provides the transport and JSON-RPC handling.

## Decision

Use plain Java 21 with the MCP Java SDK, Jackson, picocli and SLF4J (simple binding, writing to
stderr). No Spring or other dependency-injection framework, and no database. Approvals and the
audit log are local files (M2, M3). Wiring is explicit constructor calls in `ServeCommand`.

## Consequences

- The request path is a handful of classes with no reflection-driven wiring or framework
  interceptors, so a reviewer can follow it end to end.
- Fast startup and a small dependency tree, which matters for a process that clients launch on
  demand over stdio.
- No framework features for free: configuration binding, health checks and HTTP endpoints would
  have to be built if they are ever needed.
- File-based state limits airlock to a single host (accepted for v0.1; see ADR 0003).

## Alternatives considered

- **Spring Boot**, including Spring AI's MCP support: productive, but adds startup cost, implicit
  wiring and a large dependency surface to a security component.
- **SQLite for approvals and audit:** attractive for queries, but an embedded database's
  durability and locking semantics are harder to reason about than append-only files and atomic
  renames. Revisit if multi-process access grows.
