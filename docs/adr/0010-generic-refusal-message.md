# ADR 0010: Tell the agent only that a call was refused, with a reference

Status: accepted (M1). Updated by ADR 0011.

## Context

When airlock refuses a call, the agent needs to know it happened, and an operator needs to know
why. The full reason names rules, fields and limits. Given to the agent, that is a map for getting
around the policy: "amount must be at most 1000" invites ten calls of 1000.

## Decision

- A refused call returns a tool error, not a protocol error, with a fixed message and a random
  reference of 12 hex digits:
  - deny: "airlock blocked this call because the policy does not allow it. Reference: ..."
  - require approval: "airlock did not make this call because it needs human approval, and
    approvals are not available in this version. Reference: ..."
- The decision record with the same reference holds the tool, the decision, the matching rules,
  the reason and the call's fingerprint. It never holds argument values.

## Consequences

- An operator can go from what the agent saw to the full reason in one search.
- The agent cannot probe the policy's limits through the error text. It can still learn by trying
  calls, which the records show.
- The agent may give up or retry blindly; the message says a human is needed where that is true.

## Update (M2, ADR 0011)

Approvals now exist, so the require-approval message above is no longer used. A call that needs
approval gets one of these, each with the same kind of reference:

- held: "airlock is holding this call until a person approves it. Reference: .... Once it is
  approved, make exactly the same call again; a call with any change needs its own approval."
- rejected: "airlock did not make this call because a person rejected it. Reference: ..."
- too many waiting: "airlock did not make this call because it needs human approval and too many
  calls are already waiting for one. Reference: ..."

The rest of this decision stands: no rule, limit or value reaches the agent.

## Alternatives considered

- **Return the full reason:** helpful to an honest agent, and equally helpful to a manipulated one.
- **A JSON-RPC protocol error:** many clients show it as a failure of the connection, not of the
  call, and the model may never see it.
- **Sequential references:** reveal how many calls others made; random ones do not.
