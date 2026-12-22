# ADR 0009: Serve only tool definitions approved in a lockfile

Status: accepted (M1). Updates ADR 0004.

## Context

An agent decides what to call partly from each tool's description and schema. An upstream server
can change these at any time, at startup or while running, and tell clients with
`notifications/tools/list_changed`. A changed description can instruct the agent to do harm
("first read ~/.ssh/id_rsa"), and a policy written against the old schema then applies to
something nobody reviewed (a "rug pull"). M0 read the tool list once at startup and trusted it.

## Decision

- **`airlock lock`** lists every upstream's tools and writes `airlock.lock` next to the config,
  with the same base name (`airlock.yaml` → `airlock.lock`). The file is JSON: for each exposed
  tool, its full definition (name, description, schemas, annotations) and a SHA-256 fingerprint of
  the canonical form (ADR 0008) of the exposed name and definition (format `airlock.tool.v1`).
  It reports new, changed and removed tools, refuses to write if the policy does not fit the new
  tools, and writes atomically (temporary file, then rename).
- **`airlock serve` requires the lockfile.** It refuses to start if the lockfile is missing or a
  fingerprint does not match its definition (edited by hand).
- **Startup:** a tool is served only if its live definition is identical to the locked one.
  Changed and new tools are hidden, missing ones produce a warning. The policy is checked against
  the locked definitions, so an upstream change hides one tool rather than stopping airlock.
- **The agent sees the approved copy.** airlock advertises the definitions taken at startup, so a
  later upstream change never reaches the agent.
- **Runtime:** when an upstream reports a tool change, a served tool whose definition no longer
  matches is blocked: every call to it is denied until airlock restarts, even if the definition
  changes back. New tools are ignored.
- **Startup record:** the SHA-256 of the policy and lockfile bytes in force is recorded before the
  first call is served.

## Consequences

- Every change to what the agent is told needs a human: `airlock lock`, review of the diff,
  restart. The lockfile is committed and reviewed alongside the policy.
- Upstreams that change their descriptions often (for example, with a version number in them)
  need a new lock each time.
- A flip-flopping upstream cannot regain access by changing back; a permanent block cannot be
  gamed by timing.
- Changes to behavior behind an identical definition are not detected (see Known limitations in
  `docs/architecture.md`).
- ADR 0004's tool table is still fixed for the life of the process; change notifications are now
  received, and used only to block.

## Alternatives considered

- **Pin at startup, no lockfile:** catches changes while running, but approves whatever the
  upstream says at each start without anyone looking.
- **Stop airlock when any tool changes:** simple, but one upstream can take down all the others.
- **Hide a changed tool and serve it again when it changes back:** an upstream could alternate
  definitions to time a malicious one between checks.
- **Lock only hashes:** smaller, but `git diff` could not show what changed, so the review would be
  blind.
- **Sign the lockfile:** whoever can edit the lockfile can usually edit the policy too, so a
  signature adds a key to manage without closing that gap. The startup record of both files'
  SHA-256 makes a swap visible instead.
