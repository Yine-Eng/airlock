# ADR 0006: Wrong types deny, missing fields only make decisions stricter, numbers are exact

Status: accepted (M1)

## Context

A rule like `amount: { lte: 1000 }` meets real arguments: `"1000"` as text, `null`, no `amount`
at all, or `1000.00000000000001`. Each of these is a way to get a call past a rule if the engine
guesses kindly.

## Decision

- **Wrong type or null:** a field whose value has the wrong type for its check (text where a
  number is compared, for example) denies the call.
- **Missing field:** an allow rule does not match when a field it checks is missing. A deny or
  require_approval rule treats a missing field as matching. Leaving a field out can only make the
  decision stricter.
- **Exact numbers:** policy numbers and argument numbers are compared as `BigDecimal`, never as
  binary doubles. `1000.00000000000001` is greater than `1000`, and `1e3` equals `1000`.

## Consequences

- An agent cannot pass a check by changing a value's type or by leaving a field out.
- A legitimate call with a sloppy type is denied too; the reference in the refusal points to a
  decision record that names the field.
- Numbers that a double cannot hold exactly are also rejected when the call is fingerprinted (ADR
  0008), so the upstream, which may well use doubles, never receives a value that the policy read
  differently.

## Alternatives considered

- **Coerce types** (`"1000"` → 1000): convenient, but the policy and the upstream may coerce
  differently, which is exactly the gap an attacker uses.
- **Treat a missing field as not matching every rule:** then leaving `amount` out of a transfer
  skips the `gt: 10000` deny rule.
- **Doubles:** `1000.00000000000001` rounds to `1000` and passes `lte: 1000`.
