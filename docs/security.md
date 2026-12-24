# Security: what airlock protects against, and what it does not

This is airlock's threat model for v0.1 as it stands after M3 (the audit log). It says what
airlock is trusted to do, under which setup, and where its protection ends. No part of it should be
read as "airlock makes an agent safe"; it makes specific things impossible or visible.

## What airlock is for

An AI agent proposes tool calls; airlock decides which ones run. The agent may be wrong, or under a
prompt injection: instructions hidden in a web page, an email or a tool result that make it act
against its user. airlock assumes that can happen at any time, and makes sure the agent can only
do what the policy allows, and only with a person's approval where the policy asks for one.

## Who is trusted

| Party | Trusted to | Not trusted to |
|---|---|---|
| The agent (MCP client) | nothing | choose which calls run, see policy limits, approve its own calls |
| Upstream servers | run their own code, as airlock's user | change their tool definitions unreviewed, approve calls |
| The operator | write `airlock.yaml`, the policy and the lockfile; decide approvals | (fully trusted) |

An upstream server is a program airlock launches. It runs as airlock's user and can do whatever
that user can: read its files, use the network. airlock does not sandbox it. What airlock does
control is what the agent can ask it to do, and which of its tool definitions the agent sees.

## What airlock guarantees

Assuming airlock runs as a user that cannot write the approvals `decisions/` folder or the
guardrail files (see the checklist below):

- **Every call is decided by the policy, and anything not allowed is denied.** A tool the agent
  was never shown cannot be called. Deny beats approval, approval beats allow. (ADR 0005)
- **Arguments mean one thing.** A message with a key twice is rejected before anything reads it, so
  the policy, the fingerprint and the upstream all see the same values. A field of the wrong type
  denies the call. Numbers are compared exactly, and numbers that cannot be represented exactly are
  rejected instead of rounded. (ADR 0006, 0007, 0008)
- **The agent sees only tool definitions you approved.** A tool whose description or schema
  changes is hidden or blocked until you run `airlock lock` again (a "rug pull"). (ADR 0009)
- **An approval is for one call, once, for a short time.** It is tied to the call's fingerprint,
  so any change to the arguments needs a new one. It is used up when the call goes through and
  expires after `approval_ttl`. Setting the system clock does not extend how long a call waits.
  (ADR 0011)
- **Nothing running as airlock can approve a call.** airlock only reads `decisions/`. An upstream
  server, or anything else running as airlock's user, cannot write a decision.
- **What a person approves is what they were shown.** The approval is tied to the call text that
  was displayed; a request file rewritten to show something else cannot approve the real call. Text
  in the arguments cannot disguise itself on screen (control codes, right-to-left overrides).
- **The agent learns nothing about the policy from a refusal.** It gets a fixed message and a
  reference; the rule and the reason go only to the record. (ADR 0010)
- **airlock fails closed.** If a call cannot be checked, fingerprinted or held, it is denied. If its
  decision cannot be written to the audit log, it is not forwarded; if the log cannot be opened,
  airlock does not start.
- **Every forwarded call is on disk first.** Its decision record is written and forced to disk
  before the call goes to the upstream, and its result after. (ADR 0013)
- **Changes to the audit log show.** A record that is changed, removed, moved or inserted, or that
  no airlock could have written, makes `airlock verify` report the log as damaged, unless every
  record after it is rewritten too (see below). A crash or a full disk does not damage the log.
- **A bad message cannot end the session.** Malformed input gets an error reply; the session stays
  open. (ADR 0007)
- **Records never contain argument values.** Decision records hold a fingerprint of the arguments,
  so secrets in them do not reach the logs.

## What airlock does not protect against (yet)

- **Running airlock as yourself.** On one user account, anything running as you, including the
  agent if it has a shell, can write a decision file. Approvals then protect nothing. airlock warns
  at startup (`decisionsWritable=true`). Use the Docker image, or a separate user.
- **The terminal check is a speed bump.** `airlock approve` needs an interactive terminal, but a
  program can fake one. It stops casual misuse; the folder permissions are the actual protection.
- **Without a saved head, a cut or a full rewrite looks intact.** The chain shows a change in the
  middle of the log. It cannot show records cut from the end, or a log rewritten from its first
  record on, because the result is again a valid chain. Only a head saved earlier catches that:
  `airlock verify --expect-head <seq>:<sha256>`. Save heads where airlock's user cannot write.
- **airlock's user can rewrite the audit log.** airlock has to write the log, so anything running
  as its user, an upstream included, can rewrite it as well. That is the case a saved head catches.
- **A missing stop record proves nothing.** A client that kills airlock, as most do on Windows,
  leaves no stop record, so `verify` only notes it. Calls running at that moment have no result.
- **The guardrail files are not protected by airlock.** Whoever can write the policy, the lockfile
  or the config controls airlock from its next start. The start record carries the SHA-256 of all
  three, as parsed, and which of them airlock's user can write, so a change shows in the log.
  Refusing files that others can write follows in its own change.
- **Upstream servers are not sandboxed.** A malicious upstream can do anything airlock's user can,
  apart from approving calls. Choose upstreams as you would any program you run, and pin their
  versions.
- **Behavior behind an unchanged definition.** The lockfile pins what a tool says it does, not what
  it does.
- **Tool results are not inspected.** A result carrying instructions for the agent is passed on;
  the agent's next call is still checked against the policy.
- **Each call is decided alone.** Fifty transfers that each pass `amount <= 1000` are each allowed.
  Limits across calls are not in v0.1.
- **Who decided is a label.** `--by` or the user name is recorded as given; it is not proof of
  identity.
- **An agent can fill the approval queue.** At most 100 calls are held; after that, calls needing
  approval are refused (which is safe, but blocks legitimate ones until requests expire).
- **A bad line from an upstream cuts airlock off from it.** That upstream's calls then time out and
  fail; it does not affect the policy. (ADR 0007, later findings)
- **Calls to tool names the agent was never shown are not recorded.** The MCP library rejects them
  before airlock's code runs. They never execute.
- **A call in flight when airlock stops** may or may not have taken effect upstream. airlock waits
  2 seconds for it, then records it as `unknown`; so is a call that timed out.

## Deployment checklist

1. Run airlock as a user that **cannot write** `airlock.approvals/decisions/`. The startup line
   should say `decisionsWritable=false`, with no warning. The Docker image does this.
2. Make the config, the policy and the lockfile **read-only to that user**, so an upstream server
   cannot change them for the next start. In the Docker image they belong to root.
3. Decide approvals as a different user (in Docker: `docker exec -u root`), and read the call
   shown before typing its reference.
4. Review every `airlock lock` change before committing the lockfile, and pin upstream versions.
5. Keep `approval_ttl` short; the default is 15 minutes.
6. Keep the audit folder on storage that outlives airlock (in Docker: a named volume), run
   `airlock verify` regularly, and save the head it prints where airlock's user cannot write. Check
   with `--expect-head` against the last saved head.
