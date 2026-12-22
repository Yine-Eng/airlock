# ADR 0008: Fingerprint each call from its RFC 8785 canonical form

Status: accepted (M1)

## Context

Approvals (M2) must be bound to the exact call that was approved, and records must identify a call
without storing its arguments, which may contain secrets. The same arguments can be written as
JSON in many ways: key order, whitespace, `1000` or `1e3`, escaped or literal characters.

## Decision

- Each call's arguments are written in the canonical form of RFC 8785 (JSON Canonicalization
  Scheme): keys sorted, no whitespace, one way to write each string and number.
- The fingerprint is the SHA-256 of the tool name and canonical arguments.
- One deliberate difference from RFC 8785: a number that a double cannot hold exactly is rejected
  instead of rounded, so the canonical form always means exactly what was sent. The call is denied.
- Nesting is limited to 100 levels: a value inside more than 100 objects and lists cannot be
  fingerprinted, so the call is denied. The writer uses a loop with its own stack, not recursion,
  so checking the limit never depends on the thread's stack size.
- The proxy copies the arguments once. The copy is fingerprinted, checked against the policy and
  forwarded, so nothing can change between the check and the forward.

## Consequences

- Two calls with the same meaning have the same fingerprint, whatever their formatting.
- Records carry the fingerprint, never argument values.
- Calls with numbers like `1000.00000000000001` are denied. Real tools rarely need more precision
  than a double; a tool that does should take the number as text.
- Calls nested more than 100 levels deep are denied, with a decision record. Real tool arguments
  are a few levels deep. The limit also keeps such calls away from code that does recurse, such as
  the SDK's JSON serializer that would send the call upstream.
- The same canonical form is used for tool definitions in the lockfile (ADR 0009), so the same
  limit applies to them: `airlock lock` refuses a definition nested more than 100 levels deep, and
  `airlock serve` hides it like any other changed tool.

## Alternatives considered

- **Hash the raw message bytes:** formatting differences would give one call many fingerprints.
- **Hash Jackson's default output:** key order and number formatting are not specified, so a
  library upgrade could change every fingerprint.
- **Strict RFC 8785, rounding numbers:** two different requests would share one fingerprint.
- **A recursive writer with a depth limit:** simpler, and the first version did this with a limit
  of 1000. How much stack each level takes depends on the JVM and on how far the JIT has compiled
  the code, so the same input was rejected cleanly on one machine and overflowed the stack on
  another (CI, December 2026). A `StackOverflowError` is not an exception, so it also skipped the
  deny-on-failure path.
