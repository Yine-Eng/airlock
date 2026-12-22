# ADR 0005: A small YAML policy where the strictest matching rule wins

Status: accepted (M1)

## Context

Every tool call needs a decision: allow, deny or require human approval. The people who write the
policy are operators reviewing what an agent may do, not programmers. A policy that is hard to
read is reviewed badly, and a policy language that can express anything can also hide anything.

## Decision

- **Format:** YAML, version 1. A policy is a list of rules; each rule has an `id`, one `tool`
  (the exposed name, see ADR 0004), a `decision`, and optional `when` conditions on argument
  fields. All conditions of a rule must hold for it to match.
- **Checks:** `equals`, `one_of`, `gt`, `gte`, `lt`, `lte` and `present`. Nested fields use dots
  (`fields.email`). Nothing else: no expressions, regular expressions or scripts.
- **Combining:** every matching rule applies and the strictest decision wins:
  deny > require_approval > allow. A call that no rule allows is denied.
- **Strict loading:** unknown or duplicate keys, wrong value types and rules that can never match
  stop airlock from starting. At startup the policy is also checked against the tools' input
  schemas, so a misspelled tool or field, or a number check on a text field, is an error rather
  than a rule that silently never fires.

## Consequences

- Rule order does not matter, so adding a rule can only make decisions stricter or open exactly
  what it names. A broad allow cannot override a specific deny written above or below it.
- Forgetting a rule fails closed: the call is denied.
- Some policies cannot be expressed, such as string patterns, limits across calls, or conditions
  that compare two fields. These are deliberate gaps until there is a clear need.

## Alternatives considered

- **First matching rule wins** (firewall style): familiar, but the decision depends on order, and
  a rule added in the wrong place silently overrides another.
- **A general policy language** (OPA/Rego, CEL): far more expressive, but harder to review, a large
  dependency, and the expressiveness is not needed for v0.1.
- **JSON:** stricter to parse, but no comments, and comments explaining each rule matter here.
