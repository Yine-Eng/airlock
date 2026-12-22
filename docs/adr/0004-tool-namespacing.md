# ADR 0004: Tool namespacing as `<serverId>__<toolName>`

Status: accepted (M0)

## Context

airlock aggregates tools from several upstream servers into one `tools/list`. Two servers may
both offer a tool called `read_file`, and the policy must know which server a call is for. The
MCP Java SDK 2.1.0 validates tool names against `[A-Za-z0-9_.-]{1,128}`, so the separator must
come from that set.

## Decision

- Exposed name: `serverId + "__" + upstreamToolName`, e.g. `brokerage__transfer`.
- Server ids match `[a-z][a-z0-9-]{0,31}`: lowercase, no `_` and no `.`, so the first `__` in an
  exposed name always ends the server id, even when the upstream tool name itself contains `__`.
- Resolution is an exact lookup in a table built from the upstreams' `tools/list` at startup. It
  never splits or normalizes the incoming name, so case variants (`BROKERAGE__transfer`), missing
  prefixes (`transfer`) and unknown prefixes do not resolve.
- Upstream tools whose exposed name would be invalid (bad characters, over 128 characters) are
  skipped with a warning on stderr rather than renamed.

## Consequences

- Names are readable to humans and to the agent, and policy rules can refer to them directly.
- Long upstream tool names get 128 minus (id length + 2) characters.
- The table is fixed for the life of the process. Upstream `tools/list_changed` notifications are
  not relayed in v0.1. Since M1 they are received and used to block changed tools (ADR 0009).

## Alternatives considered

- **`.` separator** (`brokerage.transfer`): also valid and unambiguous under the id rules above.
  `__` was preferred because it stays visually distinct from upstream names that contain dots.
- **Single `_`:** ambiguous, because upstream names usually contain underscores.
- **No namespacing, reject collisions:** simpler, but makes the target server implicit, which is
  exactly what policy needs to be explicit.
