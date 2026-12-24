package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.Evaluation;

/**
 * Where airlock records what it does: {@link AuditTrail} in production, which writes the
 * hash-chained audit log, and recorders in tests.
 *
 * <p>Records never contain argument values, only the fingerprint of the call. The reason names
 * rules and fields, which is why it goes here and not to the agent.
 */
public interface AuditSink {

    /**
     * Recorded once, after the startup checks pass and before any call is served: which files are
     * in force, by the fingerprint of their bytes, and how approvals work.
     *
     * @throws NotRecorded if it could not be recorded; airlock must then not serve
     */
    void start() throws NotRecorded;

    /**
     * Recorded for every call before anything is forwarded.
     *
     * @param ref the reference id that the agent also sees when the call is not allowed
     * @param fingerprint the call's fingerprint, or null if the call could not be fingerprinted
     * @param approval what became of a call that needs approval, or null for any other decision
     * @return the decision's record number, which its result names
     * @throws NotRecorded if it could not be recorded; the call must then not be forwarded
     */
    long decision(String ref, ToolRegistry.RoutedTool tool, Evaluation evaluation, CallFingerprint fingerprint,
            ApprovalDesk.Outcome approval) throws NotRecorded;

    /**
     * Recorded after a forwarded call ends. Never throws: the call has run, so its result goes back
     * to the agent whether or not it could be recorded.
     *
     * @param decisionRecord what {@link #decision} returned for the call
     */
    void result(long decisionRecord, ResultOutcome outcome, long latencyMillis);

    /**
     * Records that airlock stops. Calls still running are waited for briefly, then recorded with
     * outcome {@link ResultOutcome#UNKNOWN}. Never throws; calling it again does nothing.
     */
    void stop();

    /** A record that could not be written. The message says why, for airlock's own log. */
    final class NotRecorded extends Exception {

        private static final long serialVersionUID = 1L;

        public NotRecorded(String message) {
            super(message);
        }

        public NotRecorded(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * The startup record, e.g. {@code airlock: startup policy=/srv/policy.yaml policySha256=...
     * lockfile=/srv/airlock.lock lockfileSha256=... decisions=/srv/airlock.approvals/decisions
     * decisionsWritable=false instance=9a8b7c6d5e4f requestTtl=1h approvalTtl=15m}. The instance is
     * the id {@code airlock pending} shows for the calls this process holds.
     */
    static String startupLine(Guardrails guardrails, ApprovalDesk approvals, boolean decisionsWritable) {
        return ("airlock: startup policy=%s policySha256=%s lockfile=%s lockfileSha256=%s decisions=%s"
                + " decisionsWritable=%s instance=%s requestTtl=%s approvalTtl=%s")
                .formatted(guardrails.policyFile(), guardrails.policySha256(),
                        guardrails.lockfileFile(), guardrails.lockfileSha256(),
                        approvals.decisionsFolder(), decisionsWritable, approvals.instance(),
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
