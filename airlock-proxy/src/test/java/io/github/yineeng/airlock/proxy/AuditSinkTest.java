package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.Decision;
import io.github.yineeng.airlock.core.policy.Evaluation;
import io.github.yineeng.airlock.core.policy.Policy;
import io.github.yineeng.airlock.core.policy.ToolCall;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AuditSinkTest {

    private static final ToolRegistry.RoutedTool TRANSFER =
            new ToolRegistry.RoutedTool("brokerage__transfer", "brokerage", "transfer");

    @Test
    void decisionLineCarriesRefToolDecisionRulesFingerprintAndReason() {
        CallFingerprint fingerprint = CallFingerprint.of(new ToolCall("brokerage__transfer", Map.of("amount", 20000)));
        Evaluation evaluation = new Evaluation(Decision.DENY, List.of("huge-transfers", "night-freeze"),
                "denied by rules huge-transfers, night-freeze");

        assertThat(AuditSink.decisionLine("3f9c2a71b04e", TRANSFER, evaluation, fingerprint)).isEqualTo(
                "airlock: decision ref=3f9c2a71b04e tool=brokerage__transfer decision=deny"
                        + " rules=huge-transfers,night-freeze sha256=" + fingerprint.sha256()
                        + " reason=\"denied by rules huge-transfers, night-freeze\"");
    }

    @Test
    void decisionLineUsesADashForNoRulesAndNoFingerprint() {
        Evaluation evaluation = new Evaluation(Decision.DENY, List.of(), "denied because no rule allows this call");

        assertThat(AuditSink.decisionLine("r", TRANSFER, evaluation, null))
                .contains(" decision=deny rules=- sha256=- reason=");
    }

    @Test
    void decisionLineUsesThePolicyNamesOfDecisions() {
        Evaluation approval = new Evaluation(Decision.REQUIRE_APPROVAL, List.of("large"), "approval required by rule large");

        assertThat(AuditSink.decisionLine("r", TRANSFER, approval, null)).contains(" decision=require_approval ");
    }

    @Test
    void reasonCannotBreakTheLineOrItsQuoting() {
        Evaluation evaluation = new Evaluation(Decision.DENY, List.of(), "a \"quoted\"\nsecond line\r\\end");

        String line = AuditSink.decisionLine("r", TRANSFER, evaluation, null);

        assertThat(line).doesNotContain("\n", "\r")
                .endsWith(" reason=\"a \\\"quoted\\\"\\nsecond line\\r\\\\end\"");
    }

    @Test
    void startupLineNamesBothFilesAndTheFingerprintsOfTheirBytes() {
        Guardrails guardrails = new Guardrails(Path.of("/srv/policy.yaml"), "a".repeat(64),
                new Policy(1, List.of()), Path.of("/srv/airlock.lock"), "b".repeat(64), ToolLockfile.of(Map.of()));

        assertThat(AuditSink.startupLine(guardrails)).isEqualTo("airlock: startup policy=" + Path.of("/srv/policy.yaml")
                + " policySha256=" + "a".repeat(64) + " lockfile=" + Path.of("/srv/airlock.lock")
                + " lockfileSha256=" + "b".repeat(64));
    }
}
