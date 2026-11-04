# airlock

A guardrail proxy for AI agent tool calls over the [Model Context Protocol](https://modelcontextprotocol.io).

An LLM may propose actions; deterministic code decides what executes, and every decision is
recorded. airlock sits between an MCP client (the agent) and one or more upstream MCP servers.
For every tool call it is designed to evaluate a declarative policy (allow, deny or require human
approval), bind approvals to the exact arguments, forward allowed calls unchanged, and append a
hash-chained audit record.

**Status: work in progress, v0.1 in development.** The pass-through proxy (M0) is in place:
airlock aggregates and namespaces upstream tools and forwards calls. Policy, approvals and audit
are not implemented yet, so **airlock currently allows every call.**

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
