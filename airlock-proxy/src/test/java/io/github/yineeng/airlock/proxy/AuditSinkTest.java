package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.approval.ApprovalDecision;
import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.Decision;
import io.github.yineeng.airlock.core.policy.Evaluation;
import io.github.yineeng.airlock.core.policy.Policy;
import io.github.yineeng.airlock.core.policy.ToolCall;
import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuditSinkTest {

    private static final ToolRegistry.RoutedTool TRANSFER =
            new ToolRegistry.RoutedTool("brokerage__transfer", "brokerage", "transfer");

    @Test
    void decisionLineCarriesRefToolDecisionRulesFingerprintAndReason() {
        CallFingerprint fingerprint = CallFingerprint.of(new ToolCall("brokerage__transfer", Map.of("amount", 20000)));
        Evaluation evaluation = new Evaluation(Decision.DENY, List.of("huge-transfers", "night-freeze"),
                "denied by rules huge-transfers, night-freeze");

        assertThat(AuditSink.decisionLine("3f9c2a71b04e", TRANSFER, evaluation, fingerprint, null)).isEqualTo(
                "airlock: decision ref=3f9c2a71b04e tool=brokerage__transfer decision=deny"
                        + " rules=huge-transfers,night-freeze sha256=" + fingerprint.sha256()
                        + " reason=\"denied by rules huge-transfers, night-freeze\"");
    }

    @Test
    void decisionLineUsesADashForNoRulesAndNoFingerprint() {
        Evaluation evaluation = new Evaluation(Decision.DENY, List.of(), "denied because no rule allows this call");

        assertThat(AuditSink.decisionLine("r", TRANSFER, evaluation, null, null))
                .contains(" decision=deny rules=- sha256=- reason=");
    }

    @Test
    void decisionLineUsesThePolicyNamesOfDecisions() {
        Evaluation approval = new Evaluation(Decision.REQUIRE_APPROVAL, List.of("large"), "approval required by rule large");

        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null, new ApprovalDesk.Held("r", true))).contains(" decision=require_approval ");
    }

    @Test
    void reasonCannotBreakTheLineOrItsQuoting() {
        Evaluation evaluation = new Evaluation(Decision.DENY, List.of(), "a \"quoted\"\nsecond line\r\\end");

        String line = AuditSink.decisionLine("r", TRANSFER, evaluation, null, null);

        assertThat(line).doesNotContain("\n", "\r")
                .endsWith(" reason=\"a \\\"quoted\\\"\\nsecond line\\r\\\\end\"");
    }

    @Test
    void reasonCannotHideOrRedrawPartOfTheLine() {
        // A line separator, a terminal command that erases the line, and a right-to-left override.
        Evaluation evaluation = new Evaluation(Decision.DENY, List.of(), "a\u2028b\u001b[2Kc\u202ed");

        assertThat(AuditSink.decisionLine("r", TRANSFER, evaluation, null, null))
                .endsWith(" reason=\"a\\u2028b\\u001b[2Kc\\u202ed\"");
    }

    @Test
    void decisionLineSaysWhatBecameOfACallThatNeedsApproval() {
        Evaluation approval = new Evaluation(Decision.REQUIRE_APPROVAL, List.of("large"), "approval required by rule large");
        ApprovalDecision approved = new ApprovalDecision("r", "a".repeat(64), ApprovalDecision.Verdict.APPROVE,
                Instant.parse("2026-12-22T10:00:00Z"), "sampson");
        ApprovalDecision rejected = new ApprovalDecision("r", "a".repeat(64), ApprovalDecision.Verdict.REJECT,
                Instant.parse("2026-12-22T10:00:00Z"), "ops \"lead\"");

        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null, new ApprovalDesk.Held("r", true)))
                .endsWith(" sha256=- approval=held reason=\"approval required by rule large\"");
        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null,
                new ApprovalDesk.Held("3f9c2a71b04e", true, "2bb1f4d10a43")))
                .endsWith(" sha256=- approval=held replaces=2bb1f4d10a43 reason=\"approval required by rule large\"");
        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null, new ApprovalDesk.Held("r", false)))
                .contains(" approval=waiting reason=");
        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null, new ApprovalDesk.Approved("r", approved)))
                .contains(" approval=approved by=\"sampson\" reason=");
        // An approver's name is quoted like the reason, so it cannot fake another field.
        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null, new ApprovalDesk.Rejected("r", rejected)))
                .contains(" approval=rejected by=\"ops \\\"lead\\\"\" reason=");
        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null, new ApprovalDesk.Full()))
                .contains(" approval=full reason=");
    }

    @Test
    void startupLineNamesBothFilesTheFingerprintsOfTheirBytesAndHowApprovalsWork(@TempDir Path dir)
            throws IOException {
        Guardrails guardrails = new Guardrails(Path.of("/srv/policy.yaml"), "a".repeat(64),
                new Policy(1, List.of()), Path.of("/srv/airlock.lock"), "b".repeat(64), ToolLockfile.of(Map.of()));
        ApprovalDesk approvals = ApprovalDesk.open(dir.resolve("airlock.approvals"),
                new ApprovalSettings(Duration.ofHours(2), Duration.ofMinutes(90)), file -> List.of(), w -> { });

        assertThat(AuditSink.startupLine(guardrails, approvals, false)).isEqualTo("airlock: startup policy="
                + Path.of("/srv/policy.yaml") + " policySha256=" + "a".repeat(64) + " lockfile=" + Path.of("/srv/airlock.lock")
                + " lockfileSha256=" + "b".repeat(64) + " decisions=" + dir.resolve("airlock.approvals/decisions")
                + " decisionsWritable=false instance=" + approvals.instance() + " requestTtl=2h approvalTtl=90m");
        assertThat(approvals.instance()).matches("[0-9a-f]{12}");
    }
}
