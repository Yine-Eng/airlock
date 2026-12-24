# ADR 0013: A hash-chained audit log, shared by every airlock process

Status: accepted (M3). It covers the format, the writer, how airlock uses the log, and
`airlock verify`.

## Context

airlock's decisions were audit lines on stderr: easy to lose, and nothing showed whether a line
was later changed or removed. The log has to show tampering, survive crashes and full disks, and
stay one record of the truth when several airlock processes share one config.

## Decision

**Format.** One record per line in `<config base>.audit/audit.jsonl`, each the RFC 8785 standard
form of a JSON object, written as UTF-8. Every record has `version`, `seq` (counting from 1),
`prev` (the SHA-256 of the previous line's bytes; 64 zeros for the first), `time`, `instance` and
`type`. The types are `start`, `decision`, `result` (naming its decision by `decision_seq`),
`torn` and `stop`. Argument values are never stored; a call is recorded by its fingerprint. A line
is read back only if it is byte for byte what airlock would write for the record it holds.

**A permanent rule for every future format version.** Each record keeps a top-level `seq` and
`prev` with exactly this meaning, and a `torn` record keeps its top-level `type`, `offset`,
`length` and `sha256`. That lets an older `airlock verify` check the whole chain of a newer log:
it stops reading what records say at the first record of an unknown version, but still checks
`seq` and `prev` on every line to the end of the file. A line whose `seq` or `prev` is missing,
unreadable (a key given twice included) or wrong is damage. So marking an edited record as a
newer version hides nothing: the next line's `prev` still has to match its bytes. Only a chain
intact to the end is reported as "not supported".

**What makes a record possible.** An airlock instance starts once. Its decisions, results and
stop come after its start and before its stop; anything else is damage. A `torn` record may also
come from an instance with no start record, anywhere, with nothing required after it: a starting
airlock writes its torn record and its start record in one write, and a power cut can keep the
first and lose the second. A torn record from an instance that already stopped is damage. A log
with no records is reported as having none, not as intact.

The one power cut that does leave damage is a cut inside that seal: when the half-written line got
the line break that ends it, but the torn record did not get all of its own. The half-line is
then a complete line that is not a record, and nothing seals it. airlock refuses to start on it,
and `verify` reports it, until it is recovered by hand (below). Cutting the write at every byte
position, and starting airlock after each, gives damage only in that range.

**Writing.** All file and lock work happens on one writer thread per log, so an interrupt can
neither lose a record nor break the log. A record may wait 5 seconds in all, behind other records
and for the lock; one still queued when its time runs out is never written. Under the lock in
`audit.lock`, the writer:

1. checks that the last record it wrote is still there, byte for byte, and stops writing for
   good if the file was cut, replaced, deleted or rewritten;
2. continues the chain from the last complete line, which must be a valid record;
3. seals a half-written last line, left by a writer that died, with a `torn` record naming its
   offset, length and SHA-256. The line is kept as evidence, never cut;
4. writes the record in one write and forces it to disk before returning. When a new log is
   begun, its folder is forced too, so the new file itself survives a power cut. Java cannot force
   a folder on Windows, so there this step is skipped: every record in the file is still forced,
   and the only risk is losing a brand-new log file in a power cut right after it was created. The
   next start would then say `new audit log`. On other systems, a folder that cannot be opened is
   reported in one notice and airlock goes on.

If that write fails part way, as on a full disk, the writer cuts the file back to its size before
the write and forces the cut. That removes only bytes it has just written and never reported as
written. If the cut is confirmed, the record is refused and the log goes on once there is space;
otherwise, or if forcing fails, the log is broken and refuses every record until airlock restarts.

**The lock** is a file of its own, because closing any channel to a file can release this JVM's
locks on it, and a lock on the log would stop `verify` from reading it on Windows. A process that
has just released it leaves it free for 2 ms, so another process waiting for it gets its turn.

**How airlock uses the log.** `airlock serve` opens the log after its startup checks and before it
serves anything; if the log cannot be opened, airlock exits with code 1. The start record holds
the airlock version, the config, policy and lockfile with the SHA-256 of the bytes that were
parsed (each file is read once), where approvals are read from, which of the three files
airlock's own user can write (`guardrails_writable`), and the approval time limits. stderr gets one
line per record, ending in `record=<seq>:<sha256>`, and a head right after the start record, so
there is an anchor even if airlock is killed later.

- Every decision is recorded before anything is forwarded. A decision that is not written refuses
  that call only; the agent is told the call was not made and given its reference. Once the log is
  broken, every call is refused until airlock restarts.
- An approved call whose decision is not written is refused, and its approval is **spent**: the
  approval was used up when the call was checked, and is not given back, so one approval can never
  let two calls through, nor a call through without a record. The person approves again.
- Each forwarded call gets one result: `ok`, `error` (the upstream answered with an error) or
  `unknown` (no answer, as on a timeout: the call may or may not have run). A result that cannot
  be written is reported on stderr; the call has run, so its real result still goes to the agent.

**Stopping.** When the client hangs up, or airlock is told to stop, it takes no new calls, waits up
to 2 seconds for calls still running, records the rest as `unknown`, then writes the stop record.
A result that arrives after that is reported on stderr and never written, so no call has two
results. A killed airlock writes no stop record; on Windows that is how most sessions end, which
is why a missing stop record is a note, never damage.

**`airlock verify`** checks the log on its own, sharing no code with the writer apart from the
record format, so one mistake cannot hide in both. It reads only: it takes the lock shared just
long enough to read the file's length, creates and changes no file, and works for a user who can
only read the audit folder. It checks every line on its bytes, the chain, sealed half-lines, that
each result belongs to one earlier forwarded decision of the same ref, tool and instance, and what
makes a record possible (above). Exit codes: 0 intact; 1 damaged, or the `--expect-head` given is
missing or changed; 2 not checked in full (no log, no records, a half-written last line, a newer
format, or the log stayed locked). Runs with no stop record and calls with no result are counted,
and only the latest few listed.

## Recovering by hand

If the last complete line is not a valid record, airlock refuses to start, because it cannot
continue a chain it cannot read, and it never deletes evidence itself. To recover:

1. Stop every airlock that uses the log.
2. Keep the file as evidence: move it away, for example to `audit.jsonl.damaged-<date>`, and
   keep a copy wherever you keep evidence.
3. Start airlock. It begins a new log and says `new audit log` on stderr.

The old file can still be read and checked up to the damage.

**Never delete `audit.lock` while any airlock runs.** A process holds its lock on the file it
opened. If the file is deleted and created again, the next process locks the new file while the
first still holds the old one, and both believe they hold the lock. Their records could then
interleave and break the chain.

## Consequences

- An edited, removed, reordered or inserted record shows as a broken chain, unless every record
  after it is rewritten too. Anchors outside the file (the head on stderr, `verify --expect-head`)
  are needed to catch a full rewrite or records cut from the end.
- A crash never costs more than the record being written, and leaves nothing that stops the next
  start, except a power cut inside the seal of a half-line (described above), which needs the
  steps above.
- A full disk makes airlock refuse calls (fail closed) until there is space, then it goes on by
  itself.
- Each record costs a forced write: fine at the pace tool calls arrive.
- The log belongs to airlock's user, so anything running as that user, an upstream included, can
  rewrite it. A rewrite is found only against a head saved somewhere that user cannot write.
