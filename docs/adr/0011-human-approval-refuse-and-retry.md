# ADR 0011: Human approval by refuse-and-retry, decided in a folder airlock cannot write

Status: accepted (M2). Updates ADR 0010.

## Context

A policy rule can say a call needs a person's approval (ADR 0005). Until M2, such a call was
refused. An approval has to be:

- **for exactly one call.** Approving a transfer of 5000 must not let one of 5001 through, and an
  approval must not be reusable.
- **short-lived.** It is for something happening now, not a standing permission, and changing the
  system clock must not stretch it.
- **impossible to forge from the agent's side.** The agent may be under a prompt injection, and
  upstream tools run as child processes of airlock, as the same user.
- **an informed decision.** What the person reads must be what the approval is for, and text the
  agent controls must not be able to disguise it.

MCP has no standard way to pause a tool call while a person decides. Elicitation asks the user of
the client, who may be the person the agent is acting for, and not every client supports it.

## Decision

**Refuse, then retry.** A call that needs approval returns a tool error with a reference and tells
the agent to make exactly the same call again once approved. airlock never keeps a call waiting.

- The call is held under its fingerprint: the SHA-256 of its canonical form (ADR 0008). Asking
  again before a decision returns the same reference. An approval lets through the next call with
  that fingerprint, once, and is then used up; the same call again is held anew.
- A rejected call is refused until its request expires. At most 100 calls are held at once; past
  that, a call that needs approval is refused.
- **A decision that can never count is not left blocking the call.** airlock cannot delete a
  decision file and a person cannot replace one, so such a decision would block its ref until the
  request expired. When the agent asks again, the call is instead held again under a new ref, in a
  new request file that names the old ref (`"replaces"`), with a fresh `request_ttl`; `airlock
  pending` lists it as a new call and shows the ref it replaces. This happens when the approval
  expired unused, is dated before the call was held, is for a different call or ref, or the file was
  read but is not a valid decision. The new request file is written before the old one is deleted:
  if that fails, the call is denied and stays held under its old ref. The call keeps its place, so
  this works even when 100 calls are held.
- A decision that may still count later leaves the call under its ref, with a warning: a file that
  cannot be opened right now (a permission or I/O error), or an approval dated in the future (a
  clock behind the approver's). A rejection, or an approval that still counts, is never replaced.
- If a call cannot be held for any reason, it is denied. The decision record is written before an
  approved call is forwarded; if writing it fails, the call is not made and the approval is spent.

**An approvals folder next to the config, split by who writes it.** For `airlock.yaml` it is
`airlock.approvals/`:

- `requests/<ref>.json`: written by airlock. It holds the call in its exact canonical text and the
  fingerprint, so a person reviews precisely what an approval will be tied to.
- `decisions/<ref>.json`: written by `airlock approve` or `airlock reject`, **only read by
  airlock**. Single use is tracked in airlock's memory, so airlock never needs to write here.
  The folder can therefore be made read-only to airlock's user, and then nothing running as that
  user can approve anything. The Docker image does this; airlock warns at startup when it can
  write the folder, and records `decisionsWritable` in the startup line.

**What you see is what you approve.** `airlock approve` computes the decision's fingerprint again
from the call text it showed, not from the fingerprint written next to it. A request file rewritten
to show a different call yields an approval for that different call, which can never count: the
real call is held again under a new ref, for a person to look at again.

**Time.** How long a call has waited is measured on the monotonic clock (`System.nanoTime`), which
changing the system time does not affect. Files carry UTC times (`2026-12-22T10:15:30Z`). An
approval dated before the call was held can never count; one dated in the future is ignored until
that time; one older than `approval_ttl` has expired. Both limits are set in `airlock.yaml` under
`approvals:` (defaults 1h and 15m, each between 1 minute and 24 hours, the approval no longer than
the request).

**The command line first.** `airlock pending`, `approve` and `reject` work on the folder:

- `approve` needs an interactive terminal and has the person type the reference back. It has no
  option to skip that. This is a speed bump against a program approving on its own, not a lock:
  a program can fake a terminal. The lock is the folder's permissions.
- Everything from the agent is shown as escaped JSON in printable ASCII, so control codes,
  right-to-left overrides or look-alike characters in the arguments cannot change what is shown.
  Decimals are written out in full.
- Who decided is the user name, or `--by`. It is a label for the record, not proof of identity.

## Consequences

- An agent has to understand "make the same call again". The message says so plainly; an agent
  that gives up instead loses nothing but the call.
- The person needs the reference, which the agent can relay, or `airlock pending` shows.
- Held calls are lost when airlock restarts, by design: an approval is tied to the process that
  held the call. Their request files remain until they expire; deciding on them has no effect.
- Several airlock processes can share one config and folder; each knows only its own calls, and
  `pending` shows which process holds each one.
- On a single user account (airlock run as yourself), the folder cannot protect anything: anything
  running as you can write a decision. airlock says so at startup. See
  [docs/security.md](../security.md).
- Decision files are never deleted by airlock, which cannot write their folder, and never
  replaced: every decision stays on record, including one that never counted. They are small, one
  per decision; a prune command can come later.
- A call held again gets a fresh `request_ttl`. A call can therefore wait longer than one
  `request_ttl` in total, but only if a decision file is written for it each time, which airlock
  cannot do: the agent cannot extend it by asking again.

## Alternatives considered

- **Keep the call waiting until a person decides:** an MCP tool call has no standard way to
  report "still waiting", clients time out, and the agent is stuck meanwhile.
- **MCP elicitation:** asks the client's user, who may not be the person who should approve, and
  needs client support. A possible later addition on top of this design.
- **Slack or email approvals:** need an endpoint that receives the answer, and its own
  authentication. A later addition, writing to the same `decisions/` folder.
- **Approvals in a store airlock can write** (for example marking a decision used): then anything
  running as airlock could also write approvals. Tracking use in memory keeps airlock read-only.
- **A `--yes` flag for scripts:** an agent with a shell would use it. Approving is meant to be done
  by a person.
- **The wall clock for how long a call waits:** setting the clock back would keep a call waiting,
  and approvable, past its limit.
- **Approving the tool rather than the call** ("allow transfers for 10 minutes"): far broader than
  what the person reviewed.
