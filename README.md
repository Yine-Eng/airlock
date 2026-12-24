# airlock

A guardrail proxy for AI agent tool calls over the [Model Context Protocol](https://modelcontextprotocol.io).

An LLM may propose actions; deterministic code decides what executes, and every decision is
recorded. airlock sits between an MCP client (the agent) and one or more upstream MCP servers.
For every tool call it is designed to evaluate a declarative policy (allow, deny or require human
approval), bind approvals to the exact arguments, forward allowed calls unchanged, and append a
hash-chained audit record.

**Status: work in progress, v0.1 in development.** The pass-through proxy (M0), the policy engine
(M1), human approval (M2) and the audit log (M3) are in place. Every tool call is checked against a
policy and is forwarded, refused, or held until a person approves it; upstream tool definitions are
pinned in a lockfile; every decision is written to a hash-chained audit log before anything is
forwarded; and airlock refuses to start if anyone else could change its files. What airlock
protects against, and what it does not yet, is in [docs/security.md](docs/security.md).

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

airlock also creates two folders next to the config: `airlock.approvals/` (for `airlock.yaml`),
where calls wait for a decision, and `airlock.audit/`, which holds the audit log. See
[Human approvals](#human-approvals) and [The audit log](#the-audit-log).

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

## The audit log

Every decision is written to `airlock.audit/audit.jsonl` and forced to disk before the call is
forwarded; then its result is written too. If a decision cannot be written, the call is not made,
and the agent is told so with a reference. A record holds the call's fingerprint, never its
arguments. Each line holds the SHA-256 of the line before it, so a record that is changed, removed,
moved or inserted breaks the chain. Several airlock processes started from one config share one
log. The format and its rules are in [ADR 0013](docs/adr/0013-hash-chained-audit-log.md).

Check it:

```sh
java -jar airlock-proxy/target/airlock-proxy.jar verify --config examples/airlock.yaml
```

```
airlock: the audit log .../airlock.audit/audit.jsonl is intact: 8 records, 2 starts, 2 stops
airlock: head 8:ea3aef60... (save it; pass it as --expect-head next time to find a log cut at the end or rewritten)
```

The exit code is 0 if the log is intact, 1 if it is damaged, and 2 if it could not be checked in
full (no log or no records, a half-written last line, or records from a newer airlock). `verify`
only reads, so it can run while airlock is writing, and as a user who can only read the folder.
`--folder <dir>` checks an audit folder directly, such as a copy.

**Save the head.** Alone, a log that was cut at the end or rewritten from the start still checks out
as intact. A head saved earlier catches both: `verify --expect-head <seq>:<sha256>` fails unless the
log still holds that record, unchanged. airlock prints a head on stderr when it starts
(`starts this run at ...`) and when it stops (`ends at ...`), and `verify` prints the latest. Keep
heads where airlock's user cannot write, such as another machine.

A run with no stop record was killed or crashed, or is still running; a forwarded call with no
result was still running, or its airlock was killed. These are notes, not damage: a client that
ends airlock by killing it, as most do on Windows, leaves no stop record. If the log is damaged,
[ADR 0013](docs/adr/0013-hash-chained-audit-log.md#recovering-by-hand) says how to keep it as
evidence and start a new one. Never delete `audit.lock` while airlock runs.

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

### When airlock refuses its files

Before it starts, airlock checks who could change its files: the config, the policy, the
lockfile, the approvals and audit folders, and every folder above them. If anyone besides a
file's owner, the user airlock runs as, or the machine's administrators could change one, airlock
says why and exits with code 2. It has not created anything or started any upstream at that point:

```
airlock: unsafe permissions: /srv/airlock/policy.yaml can be changed by any user (mode 0666). Fix: chmod o-w '/srv/airlock/policy.yaml'
```

Each message ends with a fix: run it as the file's owner. A few cases need more than that:

- **A folder anyone can write, such as `/tmp`.** Keep airlock's files out of it: anyone could
  create `airlock.approvals` there before airlock does. airlock never tells you to change such a
  folder, and you should not: `chmod` on `/tmp` breaks other programs. Use a folder only you can
  write.
- **Windows, a folder made directly under `C:\`.** It inherits an entry that lets every signed-in
  user change it. Make the folder private when you create it (in `cmd`):

  ```bat
  mkdir C:\airlock
  icacls C:\airlock /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
  ```

  This stops the folder inheriting from `C:\`, and gives full control to you, SYSTEM (`S-1-5-18`)
  and Administrators (`S-1-5-32-544`) only. Files you put in it afterwards inherit the same
  entries. Removing just the one entry for signed-in users with `/remove` is not enough: you lose
  your own write access with it. Never run `icacls /reset` on a drive's root.
- **Windows, any other entry.** The message names the folder and the entry. If the entry is
  inherited, remove it on the folder it comes from, or move airlock's files somewhere private.
- **Docker Desktop bind mounts.** A folder mounted from Windows or macOS
  (`-v C:\work:/app/examples`) shows inside the container with mode 0777, so airlock refuses
  everything in it. Copy the files into the image, or use a named volume.

When the checks pass, airlock names who owns each file on stderr, and anyone else who owns a
folder on the way:

```
airlock: guardrail owners: config alice, policy alice, lockfile alice, requests airlock, decisions alice, audit airlock
```

Files airlock's own user can change are allowed, with a warning, because that user may be you.
On Linux and macOS, airlock creates its folders as 0755 and its files as 0644 whatever your
umask, so nothing it writes can be changed by others. Why and how: [ADR 0014](docs/adr/0014-refuse-guardrail-files-others-can-change.md).

### Docker

The image runs airlock as the user `airlock`, which cannot write `decisions/`. Keep the audit log
in a named volume, so it outlives the container:

```sh
docker build -t airlock:dev .
docker run -i --rm --name airlock -v airlock-audit:/app/examples/airlock.audit airlock:dev
```

Check the log from the volume at any time, even after the container is gone. Mounting it read-only
shows that `verify` changes nothing:

```sh
docker run --rm -v airlock-audit:/app/examples/airlock.audit:ro airlock:dev verify --config examples/airlock.yaml
```

Decide from outside the container, as root:

```sh
docker exec -u root airlock java -jar /app/airlock-proxy.jar pending --config examples/airlock.yaml
docker exec -it -u root airlock java -jar /app/airlock-proxy.jar approve --config examples/airlock.yaml <ref>
```

`--name airlock` gives the container a name to use here; a client that starts several sessions
needs a different name for each. Sessions can share the `airlock-audit` volume: they write one log
between them. The approvals folder is inside the container and goes away with it, as do the calls
it held. Without the volume, the audit log goes away with the container too.

### Without Docker

Run airlock as its own user, and let only you write `decisions/`. On Linux, with the config in
`/srv/airlock`:

```sh
sudo useradd --system airlock
sudo mkdir -p /srv/airlock/airlock.approvals/requests /srv/airlock/airlock.approvals/decisions \
    /srv/airlock/airlock.audit
sudo chown airlock /srv/airlock/airlock.approvals/requests    # airlock writes requests
sudo chown "$USER" /srv/airlock/airlock.approvals/decisions   # only you write decisions
sudo chown airlock /srv/airlock/airlock.audit                 # airlock writes the audit log
```

`/srv/airlock` itself stays owned by root, so airlock cannot create anything else there: it writes
only held calls and the audit log. Put `airlock.yaml`, `policy.yaml` and `airlock.lock` in
`/srv/airlock`, owned by you or root, so airlock can read them but not change them.

Your MCP client then starts airlock as that user, for example
`sudo -u airlock java -jar airlock-proxy.jar serve --config /srv/airlock/airlock.yaml`, and you
decide as yourself. The startup line should say `decisionsWritable=false`. Check the audit log as
yourself; reading is all `verify` needs:

```sh
java -jar airlock-proxy.jar verify --config /srv/airlock/airlock.yaml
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
