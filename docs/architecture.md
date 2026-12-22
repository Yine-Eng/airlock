# Architecture

airlock is an MCP proxy. An agent (MCP client) connects to airlock over stdio; airlock launches the
configured upstream MCP servers as subprocesses and connects to each of them over stdio. Every tool
call passes through one method, `AirlockProxy.handle`, where it is resolved, decided on, audited
and forwarded.

Status: M1 (policy engine). Approvals (M2) and the durable audit log (M3) are placeholders; they
are marked below with the milestone that implements them.

## Startup

```
airlock serve --config airlock.yaml
   1. load airlock.yaml (strict)                                      ConfigLoader
   2. read policy.yaml and airlock.lock once each; parse and           GuardrailFiles, FileSnapshot
      fingerprint the same bytes
   3. parse the policy; parse the lockfile and recompute every         PolicyLoader, ToolLockfile
      tool's fingerprint (a mismatch means it was edited by hand)
   4. launch the upstreams and list their tools                        UpstreamConnections
   5. compare each live definition with the lockfile:                  ToolLockfile.compare
        identical → served   changed or new → hidden   missing → warning
   6. check the policy against the locked input schemas                PolicyToolCheck
   7. record the startup line: policy and lockfile, with the SHA-256   AuditSink.startup
      of their bytes
   8. serve
```

Any problem in steps 1–3 or 6 stops airlock with exit code 2; an upstream that fails to start
stops it with exit code 1. `airlock lock` runs steps 1–4 and 6 against the live definitions and
writes the lockfile instead of serving.

## Request path

```
Agent / MCP client
   │  stdio, JSON-RPC (newline-delimited)
   ▼
InboundMessageGate: each raw line is checked before the SDK reads it (ADR 0007)
   │  invalid UTF-8 or JSON, duplicate keys, nested over 500 levels, bad JSON-RPC shape,
   │  oversized → error reply, session stays open; anything else is passed on byte for byte
   ▼
airlock-proxy: MCP server face (SDK StdioServerTransportProvider + McpSyncServer)
   │ tools/list  → the approved tool definitions, renamed <serverId>__<toolName>
   │ tools/call {name, arguments}
   │   0. SDK dispatch: names that were never advertised are rejected by the SDK with a
   │      JSON-RPC error (-32602) before airlock code runs
   │   1. resolve name → (serverId, upstreamToolName)                 ToolRegistry
   │   2. copy the arguments; this copy is checked and forwarded
   │   3. canonical form (RFC 8785) and SHA-256 fingerprint           CallFingerprint (ADR 0008)
   │   4. policy decision: ALLOW | DENY | REQUIRE_APPROVAL            PolicyEngine (ADR 0005, 0006)
   │      a tool blocked at runtime is denied (ADR 0009)
   │   5. approval lookup / creation                                  [M2] (M1: not forwarded)
   │   6. record the DECISION, fail closed on error                   AuditSink [M3: durable log]
   │   7. forward to upstream client, return result unchanged         UpstreamConnections
   │   8. record the RESULT                                           AuditSink [M3: durable log]
   ▼
Upstream MCP servers (subprocesses, stdio): mock brokerage (M0), mock filesystem (M4)
```

A refused call returns a tool error with a generic message and a reference; the details go only to
the decision record (ADR 0010). If the fingerprint cannot be computed, or checking fails for any
unexpected reason, the call is denied.

## Components

| Component | Module | Responsibility |
|---|---|---|
| `AirlockCli`, `ServeCommand`, `LockCommand` | airlock-proxy | Command line: `serve` and `lock`. |
| `GuardrailFiles`, `FileSnapshot`, `Guardrails` | airlock-proxy | Read the policy and lockfile once; keep each file's text and SHA-256 together. |
| `ConfigLoader`, `AirlockConfig` | airlock-proxy | Strict YAML config: unknown or duplicate keys and invalid ids fail at startup. Resolves the policy and lockfile paths next to the config. |
| `InboundMessageGate`, `JsonRpcEnvelope` | airlock-proxy | Check every raw inbound message before the SDK parses it. |
| `UpstreamConnections` | airlock-proxy | One SDK `McpSyncClient` + `StdioClientTransport` per upstream; tool listing, calls, tool change notifications. |
| `UpstreamTools`, `ToolRegistry` | airlock-proxy | Exposed names (ADR 0004) and exact lookup from exposed name to `(serverId, upstreamName)`. |
| `AirlockProxy` | airlock-proxy | MCP server face; startup comparison and the request path above. |
| `AuditSink` | airlock-proxy | Provisional record of startup, decisions and results as stderr lines; replaced in M3. |
| `PolicyLoader`, `PolicyEngine`, `PolicyToolCheck` | airlock-core | Parse the policy, decide each call, check rules against tool schemas. |
| `CanonicalJson`, `Sha256`, `CallFingerprint` | airlock-core | RFC 8785 canonical form and fingerprints. |
| `ToolLockfile` | airlock-core | Read, compare and write the lockfile. |
| `MockBrokerageServer`, `BrokerageState` | airlock-mock-brokerage | Deterministic in-memory upstream used by tests and demos. |

airlock-core has no MCP dependency: it works on parsed JSON (maps, lists, strings, numbers).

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
  upstream, and the client never receives its response. It is recorded as an error result; the
  audit log (M3) needs a way to represent "outcome unknown".

## SDK behavior airlock depends on

Verified against MCP Java SDK 2.1.0:

- **One bad inbound message ends the session.** The SDK stops reading when a line fails to parse,
  without replying (SDK issue #1172). `InboundMessageGate` answers such lines itself, so they never
  reach the SDK.
- **Unknown tool names never reach airlock code.** The SDK answers them with a JSON-RPC error.
  Such calls are rejected (which is safe) but cannot be recorded by the proxy as it stands.
- **Arguments arrive as a parsed `Map<String, Object>`.** Duplicate keys are rejected earlier, by
  the gate, so every reader sees the same values. Numbers that a double cannot hold exactly are
  rejected when the fingerprint is computed.
- **The server face validates input against the advertised schema by default.** airlock disables
  this (`validateToolInputs(false)`): the policy decides, and upstream servers still validate their
  own input.
- **Tool change notifications.** The client receives an upstream's `notifications/tools/list_changed`
  and re-lists all its tools (every page) before calling airlock's listener.

## Known limitations

- **Behavior behind an unchanged definition.** The lockfile pins what a tool says it does, not
  what it does. An upstream that keeps the approved name, description and schema but changes its
  implementation is not detected. Pin upstream versions (for example the jar or package version
  in `airlock.yaml`) for that.
- **Results are not inspected.** airlock decides on calls. A tool result that carries instructions
  aimed at the agent ("now call transfer...") is returned unchanged; the next call is still checked
  against the policy. Inspecting results is a later milestone.
- **The lockfile is not signed.** Anyone who can write the lockfile and the policy can approve
  anything, as with any configuration file. Hand edits that do not recompute the fingerprint are
  caught at startup. The startup record carries the SHA-256 of both files, so a changed file shows
  in the log from the first start that used it. Refusing world-writable guardrail files is planned
  for M3.
- **The tool list is fixed at startup.** airlock advertises `listChanged: false`. A tool an
  upstream adds while airlock runs is ignored, and a changed one is blocked (ADR 0009); both need
  `airlock lock` and a restart. A tool an upstream removes is still advertised and fails upstream
  when called.
- **Each call is decided alone.** Rules see one call's arguments. Many small transfers that each
  pass `amount <= 1000` are each allowed; limits across calls are not in v0.1.
- **Records are not durable yet.** Startup, decision and result records are stderr lines until
  the hash-chained audit log of M3.
