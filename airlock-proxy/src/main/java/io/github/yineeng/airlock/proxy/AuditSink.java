package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.Evaluation;

/**
 * Provisional seam for audit records. It is replaced in M3 by the hash-chained audit log in
 * airlock-core. The current implementation only writes a line to stderr; it is not durable and
 * not tamper-evident.
 *
 * <p>Records never contain argument values, only the fingerprint of the call. The reason names
 * rules and fields, which is why it goes here and not to the agent.
 */
public interface AuditSink {

    /**
     * Recorded once, after the startup checks pass and before any call is served: which policy and
     * lockfile are in force, by the fingerprint of their bytes. If either file is swapped, the log
     * shows from which start on.
     */
    void startup(Guardrails guardrails);

    /**
     * Recorded for every call before anything is forwarded. If recording fails, the call is not
     * forwarded.
     *
     * @param ref the reference id that the agent also sees when the call is not allowed
     * @param fingerprint the call's fingerprint, or null if the call could not be fingerprinted
     */
    void decision(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation, CallFingerprint fingerprint);

    /** Recorded after the upstream responds or fails. */
    void result(String ref, ToolRegistry.RoutedTool tool, boolean error, long latencyMillis);

    /** Writes one line per event to stderr. stdout is reserved for JSON-RPC. */
    static AuditSink stderr() {
        return new AuditSink() {
            @Override
            public void startup(Guardrails guardrails) {
                System.err.println(startupLine(guardrails));
            }

            @Override
            public void decision(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation,
                    CallFingerprint fingerprint) {
                System.err.println(decisionLine(ref, tool, evaluation, fingerprint));
            }

            @Override
            public void result(String ref, ToolRegistry.RoutedTool tool, boolean error, long latencyMillis) {
                System.err.printf("airlock: result ref=%s tool=%s error=%s latencyMs=%d%n",
                        ref, tool.exposedName(), error, latencyMillis);
            }
        };
    }

    /**
     * The startup record, e.g. {@code airlock: startup policy=/srv/policy.yaml policySha256=...
     * lockfile=/srv/airlock.lock lockfileSha256=...}.
     */
    static String startupLine(Guardrails guardrails) {
        return "airlock: startup policy=%s policySha256=%s lockfile=%s lockfileSha256=%s".formatted(
                guardrails.policyFile(), guardrails.policySha256(),
                guardrails.lockfileFile(), guardrails.lockfileSha256());
    }

    /**
     * One decision as a single line, e.g. {@code airlock: decision ref=3f9c2a71b04e
     * tool=brokerage__transfer decision=deny rules=huge-transfers sha256=... reason="denied by
     * rule huge-transfers"}.
     */
    static String decisionLine(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation,
            CallFingerprint fingerprint) {
        String rules = evaluation.matchedRules().isEmpty() ? "-" : String.join(",", evaluation.matchedRules());
        String sha256 = fingerprint == null ? "-" : fingerprint.sha256();
        // The reason is built from rule ids and field names, which are restricted to characters
        // that cannot break the line, but quotes and newlines are escaped anyway.
        String reason = evaluation.reason().replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\r", "\\r").replace("\n", "\\n");
        return "airlock: decision ref=%s tool=%s decision=%s rules=%s sha256=%s reason=\"%s\"".formatted(
                ref, tool.exposedName(), evaluation.decision().policyName(), rules, sha256, reason);
    }
}
