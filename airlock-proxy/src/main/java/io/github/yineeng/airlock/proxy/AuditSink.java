package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.io.LogText;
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
     * lockfile are in force, by the fingerprint of their bytes, and where approvals are read from.
     * If either file is swapped, the log shows from which start on.
     */
    void startup(Guardrails guardrails, ApprovalDesk approvals);

    /**
     * Recorded for every call before anything is forwarded. If recording fails, the call is not
     * forwarded.
     *
     * @param ref the reference id that the agent also sees when the call is not allowed
     * @param fingerprint the call's fingerprint, or null if the call could not be fingerprinted
     * @param approval what became of a call that needs approval, or null for any other decision
     */
    void decision(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation, CallFingerprint fingerprint,
            ApprovalDesk.Outcome approval);

    /** Recorded after the upstream responds or fails. */
    void result(String ref, ToolRegistry.RoutedTool tool, boolean error, long latencyMillis);

    /** Writes one line per event to stderr. stdout is reserved for JSON-RPC. */
    static AuditSink stderr() {
        return new AuditSink() {
            @Override
            public void startup(Guardrails guardrails, ApprovalDesk approvals) {
                System.err.println(startupLine(guardrails, approvals));
            }

            @Override
            public void decision(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation,
                    CallFingerprint fingerprint, ApprovalDesk.Outcome approval) {
                System.err.println(decisionLine(ref, tool, evaluation, fingerprint, approval));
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
     * lockfile=/srv/airlock.lock lockfileSha256=... decisions=/srv/airlock.approvals/decisions
     * decisionsWritable=false instance=9a8b7c6d5e4f requestTtl=1h approvalTtl=15m}. The instance is
     * the id {@code airlock pending} shows for the calls this process holds.
     */
    static String startupLine(Guardrails guardrails, ApprovalDesk approvals) {
        return ("airlock: startup policy=%s policySha256=%s lockfile=%s lockfileSha256=%s decisions=%s"
                + " decisionsWritable=%s instance=%s requestTtl=%s approvalTtl=%s")
                .formatted(guardrails.policyFile(), guardrails.policySha256(),
                        guardrails.lockfileFile(), guardrails.lockfileSha256(),
                        approvals.decisionsFolder(), approvals.decisionsWritable(), approvals.instance(),
                        ApprovalSettings.text(approvals.settings().requestTtl()),
                        ApprovalSettings.text(approvals.settings().approvalTtl()));
    }

    /**
     * One decision as a single line, e.g. {@code airlock: decision ref=3f9c2a71b04e
     * tool=brokerage__transfer decision=deny rules=huge-transfers sha256=... reason="denied by
     * rule huge-transfers"}. A call that needs approval also says what became of it:
     * {@code approval=held} (held for the first time), {@code approval=held replaces=2bb1f4d10a43}
     * (held again under a new ref, because the decision on the old one can never count),
     * {@code approval=waiting} (still held),
     * {@code approval=approved by="sampson"}, {@code approval=rejected by="sampson"} or
     * {@code approval=full} (too many calls waiting).
     */
    static String decisionLine(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation,
            CallFingerprint fingerprint, ApprovalDesk.Outcome approval) {
        String rules = evaluation.matchedRules().isEmpty() ? "-" : String.join(",", evaluation.matchedRules());
        String sha256 = fingerprint == null ? "-" : fingerprint.sha256();
        String approvalPart = switch (approval) {
            case null -> "";
            case ApprovalDesk.Held held -> !held.isNew() ? " approval=waiting"
                    : held.replaces() == null ? " approval=held" : " approval=held replaces=" + held.replaces();
            case ApprovalDesk.Approved approved -> " approval=approved by=\"" + quoted(approved.decision().decidedBy()) + "\"";
            case ApprovalDesk.Rejected rejected -> " approval=rejected by=\"" + quoted(rejected.decision().decidedBy()) + "\"";
            case ApprovalDesk.Full full -> " approval=full";
        };
        return "airlock: decision ref=%s tool=%s decision=%s rules=%s sha256=%s%s reason=\"%s\"".formatted(
                ref, tool.exposedName(), evaluation.decision().policyName(), rules, sha256, approvalPart,
                quoted(evaluation.reason()));
    }

    /**
     * Text made safe to put between quotes on one line. Reasons are built from rule ids and field
     * names, and approvers' names have no control characters, but backslashes, quotes and anything
     * {@link LogText#oneLine} escapes are escaped anyway.
     */
    private static String quoted(String text) {
        return LogText.oneLine(text.replace("\\", "\\\\").replace("\"", "\\\""));
    }
}
