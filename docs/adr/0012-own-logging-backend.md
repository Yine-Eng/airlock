# ADR 0012: Escape library log records with airlock's own SLF4J backend

Status: accepted (fix after M2).

## Context

airlock escapes outside text before writing it to its log (`LogText.oneLine`), so a tool name, a
file key or an upstream's error message cannot start a line that looks like one of airlock's
records. The MCP SDK, which runs inside airlock, logs through SLF4J, and its messages quote what
upstream servers send: tool names, error messages, unreadable lines. slf4j-simple wrote those to
stderr as they were, and offers no way to escape them. CI showed it: a tool name holding a line
separator reached airlock's log raw through the SDK's tool name warning.

## Decision

- airlock-proxy has its own SLF4J backend (`proxy.log`, three small classes) instead of
  slf4j-simple. It prints records like slf4j-simple did (`[thread] WARN logger - message`), WARN
  and above, to stderr only, each record in one call.
- Everything in a record is escaped: thread and logger names, the message with its arguments, and
  each exception, cause and suppressed exception. An exception follows on lines indented by at
  least four spaces, so none can pass for an `airlock:` line. Placeholders are filled in by
  airlock, not by SLF4J's formatter, which reports a failing `toString()` on stderr unescaped.
- Logging never throws: a record that cannot be built is replaced by a short note, and a failing
  stderr is ignored.
- It is the only SLF4J provider in airlock-proxy. The mock brokerage keeps slf4j-simple; its
  runnable jar is now a separate file, so the module jar that airlock-proxy's tests use does not
  carry slf4j-simple inside it.

## Consequences

- No new dependency, and nothing to configure: the level is fixed at WARN.
- A library cannot forge or redraw a line in airlock's log, whatever text it quotes.
- Debug logging from libraries is not available. If it is ever needed, a level setting can be
  added then.
