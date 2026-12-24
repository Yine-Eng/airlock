# Architecture

airlock is an MCP proxy. An agent (MCP client) connects to airlock over stdio; airlock launches the
configured upstream MCP servers as subprocesses and connects to each of them over stdio. Every tool
call passes through one method, `AirlockProxy.handle`, where it is resolved, decided on, audited
and forwarded.

Status: M3 (the audit log). What airlock protects against, and what it does not, is in
[security.md](security.md).

## Startup

```
airlock serve --config airlock.yaml
   1. check airlock.yaml: nobody else may change it, or any folder     PermissionChecks,
      above it                                                         GuardrailCheck
   2. read airlock.yaml once; parse and fingerprint the same bytes     ConfigLoader, FileSnapshot
      (strict)
   3. check policy.yaml, airlock.lock, requests/, decisions/ and the   PermissionChecks,
      audit folder; a missing one through the folder it would be       GuardrailCheck
      created in
   4. read policy.yaml and airlock.lock once each; parse and           GuardrailFiles, FileSnapshot
      fingerprint the same bytes
   5. parse the policy; parse the lockfile and recompute every         PolicyLoader, ToolLockfile
      tool's fingerprint (a mismatch means it was edited by hand)
   6. create the missing folders of <config base>.approvals/ and       ApprovalDesk, NewFiles
      <config base>.audit/
   7. check those folders again, and audit.jsonl and audit.lock if     PermissionChecks
      they are there; print who owns each guardrail file, and warn
      about any airlock's own user can change
   8. launch the upstreams and list their tools                        UpstreamConnections
   9. compare each live definition with the lockfile:                  ToolLockfile.compare
        identical → served   changed or new → hidden   missing → warning
  10. check the policy against the locked input schemas                PolicyToolCheck
  11. open the audit log <config base>.audit/audit.jsonl and write     AuditTrail, AuditLog
      the start record: config, policy and lockfile with the SHA-256
      of their bytes, which of them airlock's user can write, the
      decisions folder and whether airlock can write it, this
      process's id and the approval time limits; print the head
  12. serve
```

A permission check that fails, or any problem in steps 2, 4, 5 or 10, stops airlock with exit code
2. Nothing is created before step 6, and no upstream starts before step 8. An audit folder that
cannot be created, an upstream that fails to start, or an audit log that cannot be opened stops it
with exit code 1. `airlock lock` checks the config, the policy and the lockfile (or the folder it
would be written in), then runs steps 2, 4, 5, 8 and 10 against the live definitions and writes
the lockfile instead of serving.

## Permission checks

```
for each guardrail file or folder:
  follow the path one name at a time, links included           PathWalk
  read who owns each folder on the way, and who may change it  DiskInspector (mode bits or
                                                               Windows access list)
  refuse if anyone but the owner, airlock's user or root       GuardrailCheck, Identity
  (Windows: TrustedInstaller, SYSTEM, Administrators) could
  change, replace or add to what matters
```

- Folders above the item count only for what replaces something on the way. The item's own
  folder, `decisions/` and the audit folder also count for new files. The sticky bit is accepted
  above the item only. The whole rule is in ADR 0014.
- Every finding also says whether airlock's own user can change the item. That one answer feeds
  the warnings, the startup line and the start record.
- Each decision file is checked again when it is read (`OthersCanChange`). One that others could
  change never counts.
- `NewFiles` creates everything airlock writes: folders 0755 and files 0644 on Linux and macOS,
  whatever the umask.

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
   │   5. REQUIRE_APPROVAL only: hold the call, or find its decision  ApprovalDesk (ADR 0011)
   │      held / rejected / too many waiting → refused with a message
   │      approved → forwarded once; the approval is used up
   │   6. write the DECISION record and force it to disk;              AuditTrail, AuditLog
   │      not written → refused, nothing forwarded (ADR 0013)
   │   7. forward to upstream client, return result unchanged         UpstreamConnections
   │   8. write the RESULT record: ok, error or unknown; if it         AuditTrail, AuditLog
   │      cannot be written, say so on stderr and still return it
   ▼
Upstream MCP servers (subprocesses, stdio): mock brokerage (M0), mock filesystem (M4)
```

A refused call returns a tool error with a generic message and a reference; the details go only to
the decision record (ADR 0010). If the fingerprint cannot be computed, the call cannot be held, or
checking fails for any unexpected reason, the call is denied.

## The audit log

```
airlock serve (AuditTrail → AuditLog)        airlock.audit/                 airlock verify (AuditVerifier)
  one writer thread per process: under   ──► audit.lock   (shared lock) ◄── reads the length under
  the lock, check its own last record,       audit.jsonl                ◄── a shared lock, then
  seal a half-written line, append,                                         every line, read only
  force to disk
```

- One RFC 8785 JSON line per record, each holding the SHA-256 of the line before it. Records:
  `start`, `decision`, `result`, `torn` (seals a half-written line a crash left), `stop`.
- A decision not written refuses that call; a broken log (for example deleted while airlock runs)
  refuses every call until restart. Stopping takes no new calls, waits 2 s, records running calls
  as `unknown`, then writes `stop`.
- `airlock verify` shares no code with the writer. Exit codes 0 intact, 1 damaged, 2 not checked in
  full. The whole design is in ADR 0013.

## Approvals

```
airlock (ApprovalDesk)                 airlock.approvals/              a person (ApprovalFolder)
  hold: write requests/<ref>.json ──►  requests/   ◄── read ────────  airlock pending / approve
  retry: read decisions/<ref>.json ◄─  decisions/  ◄── write ───────  airlock approve / reject
```

- airlock writes `requests/` and only reads `decisions/`, so `decisions/` can be read-only to
  airlock's user. Which calls are held, and whether an approval was used, lives in airlock's memory.
- An approval counts only if it names the held ref, carries the fingerprint of the held call
  (computed from the call text the person was shown), is dated after the call was held and not in
  the future, and is younger than `approval_ttl`. Otherwise it is ignored with a warning on stderr.
  If it can never count (expired, dated before the call, for another call or ref, invalid), the
  call is held again under a new ref whose request file names the old one (ADR 0011).
- How long a call has waited is measured with `System.nanoTime`. Files are written atomically
  (temporary file, then rename). On Linux and macOS they are 0644: the person deciding, meant to
  be a different user, can read them, and nobody else can change them.

## Components

| Component | Module | Responsibility |
|---|---|---|
| `AirlockCli`, `ServeCommand`, `LockCommand`, `VerifyCommand` | airlock-proxy | Command line: `serve`, `lock` and `verify`. |
| `PendingCommand`, `DecisionCommand`, `Terminal`, `CliIo` | airlock-proxy | Command line: `pending`, `approve`, `reject`; the terminal a person confirms at. |
| `GuardrailFiles`, `FileSnapshot`, `Guardrails` | airlock-proxy | Read the policy and lockfile once; keep each file's text and SHA-256 together. |
| `ConfigLoader`, `AirlockConfig` | airlock-proxy | Strict YAML config: unknown or duplicate keys and invalid ids fail at startup. Resolves the policy and lockfile paths next to the config. |
| `InboundMessageGate`, `JsonRpcEnvelope` | airlock-proxy | Check every raw inbound message before the SDK parses it. |
| `UpstreamConnections` | airlock-proxy | One SDK `McpSyncClient` + `StdioClientTransport` per upstream; tool listing, calls, tool change notifications. |
| `UpstreamTools`, `ToolRegistry` | airlock-proxy | Exposed names (ADR 0004) and exact lookup from exposed name to `(serverId, upstreamName)`. |
| `AirlockProxy` | airlock-proxy | MCP server face; startup comparison and the request path above. |
| `AuditSink`, `AuditTrail` | airlock-proxy | What the proxy records; `AuditTrail` writes it to the audit log and stderr, and refuses calls it cannot record. |
| `AirlockLogProvider`, `AirlockLogger` | airlock-proxy | SLF4J backend for the libraries' own log records: WARN and above, escaped, to stderr (ADR 0012). |
| `PolicyLoader`, `PolicyEngine`, `PolicyToolCheck` | airlock-core | Parse the policy, decide each call, check rules against tool schemas. |
| `CanonicalJson`, `Sha256`, `CallFingerprint` | airlock-core | RFC 8785 canonical form and fingerprints. |
| `ToolLockfile` | airlock-core | Read, compare and write the lockfile. |
| `ApprovalDesk` | airlock-core | airlock's side of approvals: hold calls, read decisions, single use, expiry. |
| `ApprovalFolder` | airlock-core | The person's side: list waiting calls, check one, write a decision. |
| `HeldCall`, `ApprovalDecision`, `ApprovalSettings` | airlock-core | The request and decision files, strictly parsed; the time limits. |
| `AtomicFiles` | airlock-core | Write a file so readers never see it half written. |
| `NewFiles` | airlock-core | Create every file and folder airlock writes, so that nobody else can change it, whatever the umask. |
| `GuardrailCheck`, `PathWalk`, `DiskInspector`, `Identity`, `Finding` | airlock-core | Who besides its owner could change a guardrail file, along the whole path; airlock's own account and the trusted ones (ADR 0014). |
| `PermissionChecks` | airlock-proxy | Run the checks for `serve` and `lock`, print every refusal, the owners line and the warnings. |
| `AuditLog`, `AuditLock`, `LogTail` | airlock-core | The audit log writer: one thread, a lock file shared by processes, sealing half-written lines. |
| `AuditRecord`, `AuditEvent` | airlock-core | The record format: strict parsing, canonical bytes. |
| `AuditVerifier`, `AuditReport`, `AuditHead` | airlock-core | Check a whole log; what was found; a saved head. |
| `MockBrokerageServer`, `BrokerageState` | airlock-mock-brokerage | Deterministic in-memory upstream used by tests and demos. |

airlock-core has no MCP dependency: it works on parsed JSON (maps, lists, strings, numbers).

## Process and stream rules

- **stdout carries only JSON-RPC.** All logging goes to stderr. `serve` keeps a private handle to
  the real stdout for the transport and redirects `System.out` to stderr, so a stray `println`
  cannot corrupt the protocol stream. Upstream stderr is relayed with a `[serverId]` prefix.
- **One record, one line.** Text from outside airlock that ends up in a log line (upstream stderr
  and tool names, keys and parser messages from files others wrote) goes through
  `LogText.oneLine`, which escapes line breaks, other control characters, Unicode line separators
  and invisible formatting characters such as text-direction overrides. Such text cannot start a
  line that looks like one of airlock's records, or redraw one in a terminal. Error reports that
  list several problems keep one problem per line, each escaped. Libraries' log records (the MCP
  SDK's above all) go through airlock's own SLF4J backend, which escapes them the same way
  (ADR 0012). Failures nothing else catches are reported the same way, each as one escaped line
  with the exception indented below it: an upstream that cannot list its tools, a command that
  fails unexpectedly, a thread that dies, and a bad command-line argument.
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

Verified against MCP Java SDK 2.1.0 (and the first point also against 2.2.1):

- **One bad inbound message ends the session.** The SDK stops reading when a line fails to parse,
  without replying (SDK issue #1172). `InboundMessageGate` answers such lines itself, so they never
  reach the SDK. The SDK's legacy client has the same behavior, and also stops on an error reply
  with `"id": null`; see ADR 0007, later findings.
- **Unknown tool names never reach airlock code.** The SDK answers them with a JSON-RPC error.
  Such calls are rejected (which is safe) but cannot be recorded by the proxy as it stands.
- **Arguments arrive as a parsed `Map<String, Object>`.** Duplicate keys are rejected earlier, by
  the gate, so every reader sees the same values. Numbers that a double cannot hold exactly are
  rejected when the fingerprint is computed.
- **The server face validates input against the advertised schema by default.** airlock disables
  this (`validateToolInputs(false)`): the policy decides, and upstream servers still validate their
  own input.
- **Tool change notifications.** The client receives an upstream's `notifications/tools/list_changed`
  and re-lists all its tools (every page) before calling airlock's listener. It follows the
  upstream's page cursors with no limit, on every notification.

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
  caught at startup. The start record carries the SHA-256 of both files, so a changed file shows
  in the log from the first start that used it. airlock refuses the files if other users can
  change them (ADR 0014), but its own user is only warned about.
- **The tool list is fixed at startup.** airlock advertises `listChanged: false`. A tool an
  upstream adds while airlock runs is ignored, and a changed one is blocked (ADR 0009); both need
  `airlock lock` and a restart. A tool an upstream removes is still advertised and fails upstream
  when called.
- **Each call is decided alone.** Rules see one call's arguments. Many small transfers that each
  pass `amount <= 1000` are each allowed; limits across calls are not in v0.1.
- **The audit log needs a saved head.** A log cut at the end or rewritten from the start is again
  a valid chain; only `verify --expect-head` with a head saved elsewhere finds that.
- **Approvals need a separate user.** If airlock can write `decisions/`, so can anything running
  as its user, an upstream included; airlock warns at startup. `airlock approve` requires a
  terminal, which a program can fake, so the folder's permissions are the real protection.
- **Held calls do not survive a restart.** Their request files stay until they expire and are
  still listed by `airlock pending`; deciding on them has no effect.
- **Decision files are never deleted.** airlock cannot write their folder; they are small, one per
  decision, and a prune command is not in v0.1.
- **The SDK's tool refetch has no page limit.** At startup airlock lists tools itself and stops
  at a repeated page cursor or after 100 pages. While serving, the SDK refetches on each change
  notification and follows cursors for as long as the upstream sends new ones, keeping every page
  in memory. A hostile upstream can use that to grow airlock's memory until it fails; it cannot
  change what airlock allows.
- **Upstream lines are not gated.** A bad line from an upstream cuts airlock off from that upstream
  (its calls time out and fail), because the SDK's client stops reading (ADR 0007).
