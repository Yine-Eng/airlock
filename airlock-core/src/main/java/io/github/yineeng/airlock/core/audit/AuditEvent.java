package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.policy.Decision;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * What one audit record says, apart from its place in the chain ({@link AuditRecord}). There are five
 * kinds, each named by the record's {@code type}.
 *
 * <p>Text that came from outside airlock (tool names, reasons, approvers' names, paths) is escaped
 * with {@link LogText#oneLine} when an event is made, so a record never holds a raw line break,
 * control character or line separator, and a reason is cut to {@value #MAX_REASON} characters.
 * Making an event twice from its own fields gives the same event, which is what lets a record be
 * read back and written again byte for byte. Argument values are never part of an event: a call
 * is recorded by its fingerprint only.
 */
public sealed interface AuditEvent
        permits AuditEvent.Start, AuditEvent.CallDecision, AuditEvent.CallResult, AuditEvent.Torn, AuditEvent.Stop {

    /** The longest reason kept, in characters after escaping. A longer one ends in {@value #CUT}. */
    int MAX_REASON = 200;

    /** What a reason cut to {@link #MAX_REASON} characters ends with. */
    String CUT = "...";

    /** The record's {@code type}. */
    String type();

    /** The event's own fields as JSON values, without the fields every record has. */
    Map<String, Object> fields();

    /**
     * airlock started serving: which files it was started with, by the SHA-256 of their bytes, and
     * how approvals work. If one of the files is changed, the log shows from which start on.
     *
     * @param airlockVersion the airlock version, such as {@code 0.1.0}
     * @param config the config file's absolute path
     * @param configSha256 the SHA-256 of the config file's bytes
     * @param policy the policy file's absolute path
     * @param policySha256 the SHA-256 of the policy file's bytes
     * @param lockfile the lockfile's absolute path
     * @param lockfileSha256 the SHA-256 of the lockfile's bytes
     * @param decisions the folder approvals are read from
     * @param decisionsWritable whether airlock's own user can write that folder, and so approve calls
     * @param guardrailsWritable which guardrail files airlock's own user can write, and so change
     * @param requestTtlSeconds how long a held call waits for a decision
     * @param approvalTtlSeconds how long an approval can be used once given
     */
    record Start(String airlockVersion, String config, String configSha256, String policy, String policySha256,
            String lockfile, String lockfileSha256, String decisions, boolean decisionsWritable,
            Set<Guardrail> guardrailsWritable, long requestTtlSeconds, long approvalTtlSeconds) implements AuditEvent {

        public Start {
            airlockVersion = AuditChecks.text(airlockVersion, "airlock_version");
            config = AuditChecks.text(config, "config");
            configSha256 = AuditChecks.sha256(configSha256, "config_sha256");
            policy = AuditChecks.text(policy, "policy");
            policySha256 = AuditChecks.sha256(policySha256, "policy_sha256");
            lockfile = AuditChecks.text(lockfile, "lockfile");
            lockfileSha256 = AuditChecks.sha256(lockfileSha256, "lockfile_sha256");
            decisions = AuditChecks.text(decisions, "decisions");
            guardrailsWritable = Set.copyOf(Objects.requireNonNull(guardrailsWritable, "guardrails_writable"));
            AuditChecks.count(requestTtlSeconds, 1, "request_ttl_seconds");
            AuditChecks.count(approvalTtlSeconds, 1, "approval_ttl_seconds");
        }

        @Override
        public String type() {
            return "start";
        }

        @Override
        public Map<String, Object> fields() {
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("airlock_version", airlockVersion);
            fields.put("config", config);
            fields.put("config_sha256", configSha256);
            fields.put("policy", policy);
            fields.put("policy_sha256", policySha256);
            fields.put("lockfile", lockfile);
            fields.put("lockfile_sha256", lockfileSha256);
            fields.put("decisions", decisions);
            fields.put("decisions_writable", decisionsWritable);
            // Always in the same order, whatever order they were given in.
            List<String> writable = new ArrayList<>();
            EnumSet.allOf(Guardrail.class).stream().filter(guardrailsWritable::contains)
                    .forEach(g -> writable.add(g.json));
            fields.put("guardrails_writable", writable);
            fields.put("request_ttl_seconds", requestTtlSeconds);
            fields.put("approval_ttl_seconds", approvalTtlSeconds);
            return fields;
        }
    }

    /** A guardrail file, as {@code guardrails_writable} names it. */
    enum Guardrail {
        CONFIG("config"), POLICY("policy"), LOCKFILE("lockfile");

        private final String json;

        Guardrail(String json) {
            this.json = json;
        }

        public String json() {
            return json;
        }

        static Optional<Guardrail> of(String json) {
            return Arrays.stream(values()).filter(g -> g.json.equals(json)).findFirst();
        }
    }

    /**
     * What airlock decided about one call, recorded before anything is forwarded.
     *
     * @param ref the reference id the agent is also told when the call is not allowed
     * @param tool the tool's name as airlock offers it
     * @param decision the decision: a call is forwarded if it is allowed, or needs approval and was approved
     * @param rules the ids of the policy rules that matched, in policy order
     * @param reason why, naming rules and fields but never values
     * @param callSha256 the call's fingerprint, or null if it could not be fingerprinted
     * @param approval what became of a call that needs approval, or null for any other decision
     */
    record CallDecision(String ref, String tool, Decision decision, List<String> rules, String reason,
            String callSha256, Approval approval) implements AuditEvent {

        public CallDecision {
            ref = AuditChecks.ref(ref, "ref");
            tool = AuditChecks.text(tool, "tool");
            Objects.requireNonNull(decision, "decision");
            rules = Objects.requireNonNull(rules, "rules").stream()
                    .map(rule -> AuditChecks.text(rule, "rules")).toList();
            reason = AuditChecks.cut(AuditChecks.text(reason, "reason"));
            callSha256 = callSha256 == null ? null : AuditChecks.sha256(callSha256, "call_sha256");
            if ((approval != null) != (decision == Decision.REQUIRE_APPROVAL)) {
                throw new IllegalArgumentException("approval: must be given exactly when the decision is "
                        + Decision.REQUIRE_APPROVAL.policyName());
            }
        }

        /** Whether the call goes on to the upstream. */
        public boolean forwarded() {
            return decision == Decision.ALLOW
                    || decision == Decision.REQUIRE_APPROVAL && approval.outcome() == ApprovalOutcome.APPROVED;
        }

        @Override
        public String type() {
            return "decision";
        }

        @Override
        public Map<String, Object> fields() {
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("ref", ref);
            fields.put("tool", tool);
            fields.put("decision", decision.policyName());
            fields.put("rules", rules);
            fields.put("reason", reason);
            fields.put("call_sha256", callSha256);
            fields.put("approval", approval == null ? null : approval.fields());
            return fields;
        }
    }

    /**
     * What became of a call that needs approval.
     *
     * @param outcome what happened
     * @param replaces for a call held again under a new ref, the ref it was held under before; else null
     * @param by for an approved or rejected call, who decided; else null
     * @param decidedAt for an approved or rejected call, when they decided; else null
     */
    record Approval(ApprovalOutcome outcome, String replaces, String by, Instant decidedAt) {

        public Approval {
            Objects.requireNonNull(outcome, "approval.outcome");
            replaces = replaces == null ? null : AuditChecks.ref(replaces, "approval.replaces");
            by = by == null ? null : AuditChecks.text(by, "approval.by");
            decidedAt = decidedAt == null ? null : decidedAt.truncatedTo(ChronoUnit.MILLIS);
            boolean decided = outcome == ApprovalOutcome.APPROVED || outcome == ApprovalOutcome.REJECTED;
            if ((by != null) != decided || (decidedAt != null) != decided) {
                throw new IllegalArgumentException("approval: by and decided_at are given exactly when the call"
                        + " was approved or rejected");
            }
            if (replaces != null && outcome != ApprovalOutcome.HELD) {
                throw new IllegalArgumentException("approval.replaces: only a newly held call replaces another");
            }
        }

        /** The approval part of a decision record for what the approval desk said. */
        public static Approval of(ApprovalDesk.Outcome outcome) {
            return switch (outcome) {
                case ApprovalDesk.Held held -> held.isNew()
                        ? new Approval(ApprovalOutcome.HELD, held.replaces(), null, null)
                        : new Approval(ApprovalOutcome.WAITING, null, null, null);
                case ApprovalDesk.Approved approved -> new Approval(ApprovalOutcome.APPROVED, null,
                        approved.decision().decidedBy(), approved.decision().decidedAt());
                case ApprovalDesk.Rejected rejected -> new Approval(ApprovalOutcome.REJECTED, null,
                        rejected.decision().decidedBy(), rejected.decision().decidedAt());
                case ApprovalDesk.Full full -> new Approval(ApprovalOutcome.FULL, null, null, null);
            };
        }

        Map<String, Object> fields() {
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("outcome", outcome.json);
            fields.put("replaces", replaces);
            fields.put("by", by);
            fields.put("decided_at", decidedAt == null ? null : AuditRecord.time(decidedAt));
            return fields;
        }
    }

    /** What became of a call that needs approval, as {@code approval.outcome} names it. */
    enum ApprovalOutcome {
        /** Held for a person for the first time, or again under a new ref. */
        HELD("held"),
        /** Already held, still waiting for a decision. */
        WAITING("waiting"),
        /** A person approved exactly this call: it is forwarded once. */
        APPROVED("approved"),
        /** A person rejected it. */
        REJECTED("rejected"),
        /** Too many calls are waiting, so it was refused without being held. */
        FULL("full");

        private final String json;

        ApprovalOutcome(String json) {
            this.json = json;
        }

        public String json() {
            return json;
        }

        static Optional<ApprovalOutcome> of(String json) {
            return Arrays.stream(values()).filter(o -> o.json.equals(json)).findFirst();
        }
    }

    /**
     * How a forwarded call ended. Each forwarded call gets at most one.
     *
     * <p>{@code decision_seq} is the exact link to the call's decision: one ref can be in several
     * decision records (held, then waiting, then approved), and only the one that let the call
     * through has a result.
     *
     * @param ref the call's ref, as in its decision record
     * @param tool the tool's name as airlock offers it
     * @param decisionSeq the seq of the decision record that let the call through
     * @param outcome how it ended
     * @param latencyMs milliseconds from forwarding the call to its end
     */
    record CallResult(String ref, String tool, long decisionSeq, ResultOutcome outcome, long latencyMs)
            implements AuditEvent {

        public CallResult {
            ref = AuditChecks.ref(ref, "ref");
            tool = AuditChecks.text(tool, "tool");
            AuditChecks.count(decisionSeq, 1, "decision_seq");
            Objects.requireNonNull(outcome, "outcome");
            AuditChecks.count(latencyMs, 0, "latency_ms");
        }

        @Override
        public String type() {
            return "result";
        }

        @Override
        public Map<String, Object> fields() {
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("ref", ref);
            fields.put("tool", tool);
            fields.put("decision_seq", decisionSeq);
            fields.put("outcome", outcome.json);
            fields.put("latency_ms", latencyMs);
            return fields;
        }
    }

    /** How a forwarded call ended, as a result's {@code outcome} names it. */
    enum ResultOutcome {
        /** The upstream answered with a result. */
        OK("ok"),
        /** The upstream answered with an error: a tool error or a JSON-RPC error. */
        ERROR("error"),
        /**
         * No answer came: a timeout, a lost connection or airlock stopping. The call may or may not
         * have run.
         */
        UNKNOWN("unknown");

        private final String json;

        ResultOutcome(String json) {
            this.json = json;
        }

        public String json() {
            return json;
        }

        static Optional<ResultOutcome> of(String json) {
            return Arrays.stream(values()).filter(o -> o.json.equals(json)).findFirst();
        }
    }

    /**
     * Seals a half-written line that a crash left at the end of the log. The line is kept, not cut
     * away, and this record says exactly which bytes it was, so they cannot be changed unnoticed.
     *
     * @param offset where the half-written line starts, in bytes from the start of the file
     * @param length how many bytes it has, without the line break added to end it
     * @param sha256 the SHA-256 of those bytes
     */
    record Torn(long offset, long length, String sha256) implements AuditEvent {

        public Torn {
            AuditChecks.count(offset, 0, "offset");
            AuditChecks.count(length, 1, "length");
            sha256 = AuditChecks.sha256(sha256, "sha256");
        }

        @Override
        public String type() {
            return "torn";
        }

        @Override
        public Map<String, Object> fields() {
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("offset", offset);
            fields.put("length", length);
            fields.put("sha256", sha256);
            return fields;
        }
    }

    /** airlock stopped cleanly. A start with no stop after it means airlock crashed or was killed. */
    record Stop() implements AuditEvent {

        @Override
        public String type() {
            return "stop";
        }

        @Override
        public Map<String, Object> fields() {
            return Map.of();
        }
    }
}
