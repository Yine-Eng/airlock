# airlock

A guardrail proxy for AI agent tool calls over the [Model Context Protocol](https://modelcontextprotocol.io).

An LLM may propose actions; deterministic code decides what executes, and every decision is
recorded. airlock sits between an MCP client (the agent) and one or more upstream MCP servers.
For every tool call it is designed to evaluate a declarative policy (allow, deny or require human
approval), bind approvals to the exact arguments, forward allowed calls unchanged, and append a
hash-chained audit record.

**Status: work in progress, v0.1 in development.** The pass-through proxy (M0) and the policy
engine (M1) are in place. Every tool call is checked against a policy and either forwarded or
refused, and upstream tool definitions are pinned in a lockfile. Human approval (M2) and the
hash-chained audit log (M3) are not implemented yet: a call that needs approval is refused, and
decisions are recorded as lines on stderr.

## Build

Requires JDK 21. The Maven Wrapper downloads Maven.

```sh
./mvnw -B verify                    # build and run all tests (Windows: mvnw.cmd -B verify)
./mvnw -B -DskipTests package       # build the jars only
```

This produces `airlock-proxy/target/airlock-proxy.jar` and
`airlock-mock-brokerage/target/airlock-mock-brokerage.jar`.

Run only the end-to-end test:

```sh
./mvnw -B -pl airlock-proxy -am verify -Dtest=ProxyPassThroughE2ETest -Dsurefire.failIfNoSpecifiedTests=false
```

## Run

From the repository root, after packaging:

```sh
java -jar airlock-proxy/target/airlock-proxy.jar serve --config examples/airlock.yaml
```

airlock speaks MCP on stdin/stdout, so it is normally launched by an MCP client rather than run
by hand. To explore it interactively with the MCP Inspector (requires Node.js):

```sh
npx @modelcontextprotocol/inspector java -jar airlock-proxy/target/airlock-proxy.jar serve --config examples/airlock.yaml
```

The example configuration fronts a mock brokerage, whose tools appear as `brokerage__get_balance`,
`brokerage__place_order`, `brokerage__transfer` and `brokerage__update_account`.

## Configure

Three files work together. The example set is in [examples/](examples):

| File | Written by | Says |
|---|---|---|
| `airlock.yaml` | you | which upstream servers to launch, and where the policy is |
| `policy.yaml` | you | which tool calls are allowed, need approval, or are denied |
| `airlock.lock` | `airlock lock` | the exact tool definitions you approved |

### Policy

A policy is a list of rules. A rule names one tool, a decision, and optional conditions on the
call's arguments:

```yaml
version: 1
rules:
  - id: small-transfers
    tool: brokerage__transfer
    decision: allow            # allow | require_approval | deny
    when:
      amount: { lte: 1000 }    # equals, one_of, gt, gte, lt, lte, present
```

- Every rule that matches a call applies, and the strictest decision wins:
  deny, then require_approval, then allow.
- A call that no rule allows is denied.
- Numbers are compared exactly, so `1000.0000001` is more than `1000`.
- A field with the wrong type denies the call. A missing field never satisfies an allow rule.
- Nested fields are written with dots: `fields.email`.

The policy is checked at startup against the tools' input schemas. A misspelled tool or field, or
a number check on a text field, stops airlock from starting instead of silently never matching.
[examples/policy.yaml](examples/policy.yaml) is a commented example.

When a call is refused, the agent gets a short message with a reference such as
`Reference: 3f9a0c1b2d4e`. The matching line on stderr has the rules and the reason, and a
fingerprint of the arguments, never their values.

### Approving upstream tools: `airlock lock`

An agent decides what to do partly from each tool's description. If an upstream server changes a
description or schema after you wrote the policy (a "rug pull"), the policy would apply to
something you never reviewed. airlock therefore serves only tool definitions you have approved.

```sh
java -jar airlock-proxy/target/airlock-proxy.jar lock --config examples/airlock.yaml
```

This fetches every upstream's tools and writes `airlock.lock` next to the config, reporting what
changed:

```
  + brokerage__transfer  (new)
  ~ brokerage__place_order  (definition changed)
  - brokerage__old_tool  (no longer offered)
```

Review the change (for example with `git diff`) and commit the lockfile with the policy.
`airlock lock` refuses to write a lockfile that the policy does not fit.

`airlock serve` then:

- refuses to start if the lockfile is missing, or was edited by hand;
- hides a tool whose definition differs from the lockfile, or that is not in it, and says so on
  stderr;
- blocks a tool whose definition changes while airlock is running, until the next restart. The
  agent keeps seeing the approved definition.

To accept a change, run `airlock lock` again, review it, and restart airlock.

### Docker

```sh
docker build -t airlock:dev .
docker run -i --rm airlock:dev
```

## Layout

| Module | Purpose |
|---|---|
| `airlock-core` | Policy, approval and audit logic. No MCP dependency. |
| `airlock-proxy` | MCP server face, upstream clients, CLI. |
| `airlock-mock-brokerage` | Deterministic mock MCP server used in tests and demos. |

Design notes: [docs/architecture.md](docs/architecture.md) and [docs/adr](docs/adr).

## License

[MIT](LICENSE)
