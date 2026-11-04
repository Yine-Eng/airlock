/**
 * Transport-independent guardrail logic: policy evaluation, the approval lifecycle and the
 * hash-chained audit log.
 *
 * <p>This module must not depend on the MCP SDK or any transport, so that every decision can be
 * unit-tested as plain Java. It is intentionally empty in M0; the policy engine (M1), approval
 * lifecycle (M2) and audit integrity (M3) are added here.
 */
package io.github.yineeng.airlock.core;
