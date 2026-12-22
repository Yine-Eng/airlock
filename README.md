# airlock

A guardrail proxy for AI agent tool calls over the [Model Context Protocol](https://modelcontextprotocol.io).

An LLM may propose actions; deterministic code decides what executes, and every decision is
recorded. airlock sits between an MCP client (the agent) and one or more upstream MCP servers.
For every tool call it is designed to evaluate a declarative policy (allow, deny or require human
approval), bind approvals to the exact arguments, forward allowed calls unchanged, and append a
hash-chained audit record.

**Status: work in progress, v0.1 in development.** The pass-through proxy (M0), the policy engine
(M1) and human approval (M2) are in place. Every tool call is checked against a policy and is
forwarded, refused, or held until a person approves it, and upstream tool definitions are pinned in
a lockfile. The hash-chained audit log (M3) is not implemented yet: decisions are recorded as lines
on stderr. What airlock protects against, and what it does not yet, is in
[docs/security.md](docs/security.md).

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

airlock also creates an approvals folder next to the config (`airlock.approvals/` for
`airlock.yaml`), where calls wait for a decision; see [Human approvals](#human-approvals).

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

## Human approvals

A call that the policy marks `require_approval` is held until a person decides. The agent gets
this back, as a tool error:

```
airlock is holding this call until a person approves it. Reference: 2bb1f4d10a43. Once it is
approved, make exactly the same call again; a call with any change needs its own approval.
```

The approval counts only for exactly that call: the same tool with the same arguments. It can be
used once, and it expires. If the agent asks again before anyone decides, the call keeps its
reference.

### Deciding

List what is waiting:

```sh
java -jar airlock-proxy/target/airlock-proxy.jar pending --config examples/airlock.yaml
```

```
airlock: 1 call is waiting for a decision

  ref:       2bb1f4d10a43
  tool:      brokerage__transfer
  held:      2026-12-22T18:52:47Z (expires 2026-12-22T19:52:47Z)
  airlock:   eb0507bf981e
  arguments:
    {
      "amount": 5000,
      "currency": "USD",
      "from_account": "ACC-1001",
      "to_account": "ACC-2001"
    }
```

`airlock:` is the id of the airlock process holding the call. Its startup line on stderr has the
same id, so you can tell several airlock processes using the same config apart.

Approve or reject by reference:

```sh
java -jar airlock-proxy/target/airlock-proxy.jar approve --config examples/airlock.yaml 2bb1f4d10a43
java -jar airlock-proxy/target/airlock-proxy.jar reject  --config examples/airlock.yaml 2bb1f4d10a43
```

`approve` shows the call again and asks you to type its reference back. It needs an interactive
terminal and has no option to skip the question, so a program running it for you cannot approve
on its own. `reject` asks nothing. Both record your user name as who decided; give another with
`--by "Your Name"`.

Once approved, the agent's next identical call is forwarded, once. A rejected call is refused
each time it is asked until its request expires.

Everything shown is printed as escaped JSON in plain ASCII, so text in the arguments cannot change
what you see (for example, terminal control codes that rewrite the line above).

### Time limits

```yaml
# airlock.yaml
approvals:
  request_ttl: 1h     # how long a call waits for a decision
  approval_ttl: 15m   # how long an approval stays usable
```

Both are optional; the values above are the defaults. Write whole minutes or hours (`15m`, `2h`),
between 1 minute and 24 hours, with `approval_ttl` no longer than `request_ttl`. How long a call
has waited is measured on a clock that changing the system time does not affect.

If an approval expires before the agent uses it, the agent's next call is held again under a new
reference, which `pending` shows with a `replaces:` line naming the old one; approve the new one.
The same happens with a decision that can never count, such as one dated before the call was held
or written for a different call. An approval dated in the future is ignored until that time.

Held calls live in the memory of the airlock process that holds them. If airlock restarts, they
are forgotten and the agent's next call is held anew, under a new reference. Their request files
stay until they expire, so `pending` still lists them, with the old process id; deciding on them
has no effect.

## Running airlock safely

An approval is a file in `airlock.approvals/decisions/`. airlock only reads that folder; it never
writes it. Anything that can write it can approve calls, so **run airlock as a user that cannot
write `decisions/`**. Otherwise anything running as that user, including an upstream tool or the
agent itself, could approve its own calls.

If airlock can write the folder, it says so at startup:

```
airlock: warning: airlock can write to .../airlock.approvals/decisions, so anything running as this
user, an upstream tool included, could approve calls; make that folder read-only to the user
airlock runs as
```

The startup line also records it (`decisionsWritable=true`). Running airlock as yourself, as in
the commands above, is fine for trying it out, not for protecting anything.

### Docker

The image runs airlock as the user `airlock`, which cannot write `decisions/`:

```sh
docker build -t airlock:dev .
docker run -i --rm --name airlock airlock:dev
```

Decide from outside the container, as root:

```sh
docker exec -u root airlock java -jar /app/airlock-proxy.jar pending --config examples/airlock.yaml
docker exec -it -u root airlock java -jar /app/airlock-proxy.jar approve --config examples/airlock.yaml <ref>
```

`--name airlock` gives the container a name to use here; a client that starts several sessions
needs a different name for each. The approvals folder is inside the container and goes away with
it, as do the calls it held.

### Without Docker

Run airlock as its own user, and let only you write `decisions/`. On Linux, with the config in
`/srv/airlock`:

```sh
sudo useradd --system airlock
sudo mkdir -p /srv/airlock/airlock.approvals/requests /srv/airlock/airlock.approvals/decisions
sudo chown airlock /srv/airlock/airlock.approvals/requests    # airlock writes requests
sudo chown "$USER" /srv/airlock/airlock.approvals/decisions   # only you write decisions
```

Your MCP client then starts airlock as that user, for example
`sudo -u airlock java -jar airlock-proxy.jar serve --config /srv/airlock/airlock.yaml`, and you
decide as yourself. The startup line should say `decisionsWritable=false`.

## Layout

| Module | Purpose |
|---|---|
| `airlock-core` | Policy, approval and audit logic. No MCP dependency. |
| `airlock-proxy` | MCP server face, upstream clients, CLI. |
| `airlock-mock-brokerage` | Deterministic mock MCP server used in tests and demos. |

Design notes: [docs/architecture.md](docs/architecture.md) and [docs/adr](docs/adr).

## License

[MIT](LICENSE)
