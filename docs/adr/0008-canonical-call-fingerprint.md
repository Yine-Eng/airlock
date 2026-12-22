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
- The proxy copies the arguments once. The copy is fingerprinted, checked against the policy and
  forwarded, so nothing can change between the check and the forward.

## Consequences

- Two calls with the same meaning have the same fingerprint, whatever their formatting.
- Records carry the fingerprint, never argument values.
- Calls with numbers like `1000.00000000000001` are denied. Real tools rarely need more precision
  than a double; a tool that does should take the number as text.
- The same canonical form is used for tool definitions in the lockfile (ADR 0009).

## Alternatives considered

- **Hash the raw message bytes:** formatting differences would give one call many fingerprints.
- **Hash Jackson's default output:** key order and number formatting are not specified, so a
  library upgrade could change every fingerprint.
- **Strict RFC 8785, rounding numbers:** two different requests would share one fingerprint.
