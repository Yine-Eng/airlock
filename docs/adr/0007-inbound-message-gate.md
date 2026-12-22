# ADR 0007: Check every raw inbound message before the MCP SDK reads it

Status: accepted (M1)

## Context

MCP Java SDK 2.1.0 stops reading stdin for good when a line fails to parse or has an unexpected
shape. One bad line, even an empty one, ends the whole session, and the client gets no error
(SDK issue #1172). The SDK also collapses duplicate JSON keys silently, so two readers of the same
message could see different values.

## Decision

A gate (`InboundMessageGate`, `JsonRpcEnvelope`) sits between stdin and the SDK and checks each
line:

- a blank line is skipped;
- a line over 16 MiB is discarded and answered with an error;
- a line that is not valid UTF-8 or JSON, has a key twice in any object, is nested more than 500
  levels deep, has trailing data, or is not JSON-RPC 2.0 in a shape the SDK handles safely is
  answered with a JSON-RPC error and not passed on;
- any other line is passed on byte for byte, unchanged.

The session stays open in every case. Rejections are logged without the message content, which
may hold secrets.

## Consequences

- A bad message costs one error reply, not the session.
- Every message the SDK sees has exactly one value per key, so the policy, the fingerprint and the
  upstream all read the same arguments.
- The 500-level limit is Jackson's default, which the SDK's own parser also applies. The gate sets
  it explicitly, so a library upgrade cannot change it unnoticed. Tool arguments are held to 100
  levels when the call is fingerprinted (ADR 0008), with a decision record rather than a parse
  error.
- Each message is parsed twice. The cost is small next to a tool call.
- If the SDK fixes #1172, the gate can shrink to the duplicate-key and size checks.

## Later findings (2026-12-22)

Rechecked on SDK 2.1.0 and 2.2.1 with the Jackson 3 mapper, in a scratch project:

- 10 of 16 kinds of bad line end the session on both versions, including a blank line and a line
  of spaces. With `STRICT_DUPLICATE_DETECTION` enabled on the mapper, a duplicate key does too.
- The SDK's legacy stdio client (`StdioClientTransport`) stops reading when it receives an error
  reply with `"id": null`, which JSON-RPC requires when a request's id cannot be read. The proposed
  server fix (SDK PR #1173) sends such replies; the client side is SDK issue #1157 (PR #1158).
- SDK 2.2.x adds new ("modern") stdio transports that already skip blank lines and keep reading
  after a bad line.

What this means for airlock:

- The gate also answers an unreadable line with `"id": null`. An agent using the legacy Java
  client would lose its session at that point, but only after sending a line that airlock could not
  read, which before the gate ended airlock's session instead.
- Lines from upstream servers to airlock have no gate. airlock talks to upstreams through the
  legacy client, so an upstream that sends a bad line cuts airlock off from that upstream: its
  calls then time out (`--upstream-timeout`, default 30 seconds) and fail.

These results were reported on the SDK issue:
https://github.com/modelcontextprotocol/java-sdk/issues/1172#issuecomment-7962009732

## Alternatives considered

- **Wait for an SDK fix:** leaves a one-line denial of service in place, and the duplicate-key
  problem remains.
- **Replace the SDK's transport:** more code to own, and it would drift from the SDK.
- **Patch or fork the SDK:** the fix belongs upstream; the gate is independent of SDK internals.
