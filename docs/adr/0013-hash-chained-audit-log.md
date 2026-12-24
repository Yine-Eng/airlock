# ADR 0013: A hash-chained audit log, shared by every airlock process

Status: accepted (M3). This record covers the format and the writer; how the proxy uses the log
and the `airlock verify` command are added as they are built.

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
stop come after its start and before its stop; anything else is damage. The one exception is a
`torn` record, which a starting airlock writes just before its own start record, so that start
must follow it at once. A log with no records is reported as having none, not as intact.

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
  start, except a crash during the very write that seals a half-line, which needs the steps
  above.
- A full disk makes airlock refuse calls (fail closed) until there is space, then it goes on by
  itself.
- Each record costs a forced write: fine at the pace tool calls arrive.
