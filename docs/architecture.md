# Architecture

airlock is an MCP proxy. An agent (MCP client) connects to airlock over stdio; airlock launches the
configured upstream MCP servers as subprocesses and connects to each of them over stdio. Every tool
call passes through one method, `AirlockProxy.handle`, where it is resolved, decided on, audited
and forwarded.

Status: M0 (pass-through). The policy, approval and audit stages are placeholders; they are marked
below with the milestone that implements them.

## Request path

```
Agent / MCP client
   │  stdio, JSON-RPC (newline-delimited)
   ▼
airlock-proxy: MCP server face (SDK StdioServerTransportProvider + McpSyncServer)
   │ tools/list  → upstream tools, renamed <serverId>__<toolName>
   │ tools/call {name, arguments}
   │   0. SDK dispatch: names that were never advertised are rejected by the SDK with a
   │      JSON-RPC error (-32602) before airlock code runs
   │   1. resolve name → (serverId, upstreamToolName)                 ToolRegistry
   │   2. canonicalize arguments (RFC 8785)                           [M1]
   │   3. policy decision: ALLOW | DENY | REQUIRE_APPROVAL            [M1] (M0 stub: ALLOW)
   │   4. approval lookup / creation                                  [M2]
   │   5. append DECISION audit record, fail closed on error          [M3] (M0 stub: stderr line)
   │   6. forward to upstream client, return result unchanged         UpstreamConnections
   │   7. append RESULT audit record                                  [M3] (M0 stub: stderr line)
   ▼
Upstream MCP servers (subprocesses, stdio): mock brokerage (M0), mock filesystem (M4)
```

## Components

| Component | Module | Responsibility |
|---|---|---|
| `AirlockCli`, `ServeCommand` | airlock-proxy | Command line. `serve` loads config, starts upstreams, serves until stdin closes. |
| `ConfigLoader`, `AirlockConfig` | airlock-proxy | Strict YAML config: unknown or duplicate keys and invalid ids fail at startup. |
| `UpstreamConnections` | airlock-proxy | One SDK `McpSyncClient` + `StdioClientTransport` per upstream; tool listing and calls. |
| `ToolRegistry` | airlock-proxy | Exact lookup from exposed name to `(serverId, upstreamName)`. See ADR 0004. |
| `AirlockProxy` | airlock-proxy | MCP server face; the request path above. |
| `CallPolicy`, `AuditSink` | airlock-proxy | Provisional M0 seams, replaced by airlock-core in M1 and M3. |
| policy, approval, audit | airlock-core | Pure Java, no MCP dependency. Empty in M0. |
| `MockBrokerageServer`, `BrokerageState` | airlock-mock-brokerage | Deterministic in-memory upstream used by tests and demos. |

## Process and stream rules

- **stdout carries only JSON-RPC.** All logging goes to stderr. `serve` keeps a private handle to
  the real stdout for the transport and redirects `System.out` to stderr, so a stray `println`
  cannot corrupt the protocol stream. Upstream stderr is relayed with a `[serverId]` prefix.
- **Exit on stdin EOF.** The SDK client stops a stdio server with `Process.destroy()`, which on
  Windows terminates the process without running shutdown hooks. airlock and the mock servers
  therefore watch stdin and shut down (stopping their own subprocesses) when it closes. If airlock
  is killed outright, the operating system closes the pipes to its upstreams, which then see EOF
  and exit.
- **In-flight calls are abandoned on shutdown.** When stdin closes, airlock stops its upstreams
  without waiting for calls already forwarded. Such a call may or may not have taken effect
  upstream, and the client never receives its response. M0 records it as an error result; the
  audit log (M3) needs a way to represent "outcome unknown".

## SDK behavior that affects later milestones

Verified against MCP Java SDK 2.1.0:

- **Unknown tool names never reach airlock code.** The SDK answers them with a JSON-RPC error.
  Such calls are rejected (which is safe) but cannot be audited by the proxy as it stands.
- **Arguments arrive as a parsed `Map<String, Object>`.** By the time the handler runs, the raw
  JSON is gone: duplicate keys have already been collapsed and numbers converted to Java types.
  Strict duplicate-key and number-format checks (M1) need access to the raw message or a parser
  configured to reject them.
- **The server face validates input against the advertised schema by default.** airlock disables
  this (`validateToolInputs(false)`) so M0 forwards arguments untouched; upstream servers still
  validate their own input.

## Known limitations

- **The tool list is read once, at startup.** airlock lists each upstream's tools when it starts
  and never again: it advertises `listChanged: false` and does not act on change notifications
  from upstreams. A tool an upstream adds later is not exposed until airlock restarts, and a tool it
  removes is still advertised and fails upstream when called. A tool that keeps its name but
  changes its description, schema or behavior is still forwarded, so a policy written against the
  startup definition ends up applying to something else (a "rug pull"). M1 decides how to handle
  this: for example, pin each tool's definition at startup and refuse calls to a tool whose
  definition has changed, or stop when an upstream's tool list changes.
