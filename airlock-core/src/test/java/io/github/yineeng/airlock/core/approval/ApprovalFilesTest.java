package io.github.yineeng.airlock.core.approval;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.approval.ApprovalDecision.Verdict;
import io.github.yineeng.airlock.core.canonical.Sha256;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.ToolCall;
import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

/** The two files approvals are made of: the held call airlock writes, and the decision a person writes. */
class ApprovalFilesTest {

    private static final Instant NOW = Instant.parse("2026-12-22T10:15:30Z");
    private static final CallFingerprint TRANSFER = CallFingerprint.of(new ToolCall("brokerage__transfer",
            Map.of("from_account", "ACC-1001", "amount", new BigDecimal("5000.50"))));

    private static HeldCall held() {
        return HeldCall.of("3f9a0c1b2d4e", "a1b2c3d4e5f6", TRANSFER, NOW, Duration.ofHours(1));
    }

    @Nested
    class HeldCalls {

        @Test
        void isWrittenAsAStableReviewableFile() {
            String sha = TRANSFER.sha256();
            assertThat(held().toJson()).isEqualTo("""
                    {
                      "version" : 1,
                      "ref" : "3f9a0c1b2d4e",
                      "instance" : "a1b2c3d4e5f6",
                      "call" : "{\\"arguments\\":{\\"amount\\":5000.5,\\"from_account\\":\\"ACC-1001\\"},\\"format\\":\\"airlock.call.v1\\",\\"tool\\":\\"brokerage__transfer\\"}",
                      "sha256" : "%s",
                      "requested_at" : "2026-12-22T10:15:30Z",
                      "expires_at" : "2026-12-22T11:15:30Z"
                    }
                    """.formatted(sha));
        }

        @Test
        void aCallHeldAgainNamesTheRefItReplacesAndReadsBack() {
            HeldCall again = HeldCall.of("3f9a0c1b2d4e", "a1b2c3d4e5f6", TRANSFER, NOW, Duration.ofHours(1),
                    "0123456789ab");

            assertThat(again.toJson()).endsWith("""
                      "expires_at" : "2026-12-22T11:15:30Z",
                      "replaces" : "0123456789ab"
                    }
                    """);
            assertThat(HeldCall.parse(again.toJson(), "test")).isEqualTo(again);
            assertThat(held().replaces()).isNull();
            assertThat(held().toJson()).doesNotContain("replaces");
        }

        @Test
        void refusesAReplacedRefThatIsNotARefOrIsTheCallsOwn() {
            String notARef = held().toJson().replace("\n}", ",\n  \"replaces\" : \"../../x\"\n}");
            String own = held().toJson().replace("\n}", ",\n  \"replaces\" : \"3f9a0c1b2d4e\"\n}");
            String notText = held().toJson().replace("\n}", ",\n  \"replaces\" : 12\n}");

            assertThatThrownBy(() -> HeldCall.parse(notARef, "f")).isInstanceOf(ApprovalFileException.class)
                    .satisfies(e -> assertThat(((ApprovalFileException) e).problems())
                            .containsExactly("replaces: must be 12 lowercase hex digits"));
            assertThatThrownBy(() -> HeldCall.parse(notText, "f")).isInstanceOf(ApprovalFileException.class)
                    .satisfies(e -> assertThat(((ApprovalFileException) e).problems())
                            .containsExactly("replaces: must be 12 lowercase hex digits"));
            assertThatThrownBy(() -> HeldCall.parse(own, "f")).isInstanceOf(ApprovalFileException.class)
                    .satisfies(e -> assertThat(((ApprovalFileException) e).problems())
                            .containsExactly("replaces: must not be the call's own ref"));
        }

        @Test
        void aKeyInTheFileCannotAddALineToTheProblemReport() {
            String file = held().toJson().replace("\n}", ",\n  \"x\\nairlock: forged\" : 1\n}");

            assertThatThrownBy(() -> HeldCall.parse(file, "f"))
                    .isInstanceOf(ApprovalFileException.class)
                    .hasMessage("cannot read held call f:\n  - x\\nairlock: forged: unknown key (expected: call,"
                            + " expires_at, instance, ref, replaces, requested_at, sha256, version)")
                    .satisfies(e -> assertThat(((ApprovalFileException) e).problems()).singleElement().asString()
                            .startsWith("x\\nairlock: forged: unknown key"));
        }

        @Test
        void readsBackExactlyAndShowsTheToolAndArguments() {
            HeldCall read = HeldCall.parse(held().toJson(), "test");

            assertThat(read).isEqualTo(held());
            assertThat(read.tool()).isEqualTo("brokerage__transfer");
            assertThat(read.arguments()).isEqualTo(Map.of("from_account", "ACC-1001", "amount", new BigDecimal("5000.5")));
        }

        @Test
        void refusesAFileWhoseCallWasEditedWithoutItsFingerprint() {
            String edited = held().toJson().replace("5000.5", "50.5");

            assertThatThrownBy(() -> HeldCall.parse(edited, "requests/3f9a0c1b2d4e.json"))
                    .isInstanceOf(ApprovalFileException.class)
                    .hasMessage("cannot read held call requests/3f9a0c1b2d4e.json:\n"
                            + "  - sha256: is not the fingerprint of the call (was the file edited?)");
        }

        @Test
        void refusesACallThatIsNotInCanonicalForm() {
            // Same meaning, different text: the fingerprint is of the text, so only one text is allowed.
            String spaced = "{\"arguments\": {}, \"format\": \"airlock.call.v1\", \"tool\": \"t\"}";
            String file = new HeldCall("3f9a0c1b2d4e", "a1b2c3d4e5f6", spaced, Sha256.hex(spaced), NOW,
                    NOW.plusSeconds(60)).toJson();

            assertThatThrownBy(() -> HeldCall.parse(file, "f"))
                    .hasMessageContaining("call: is not in canonical form");
        }

        @Test
        void refusesACallOfAnotherShape() {
            String other = "{\"format\":\"airlock.call.v2\",\"tool\":\"t\",\"arguments\":{}}";
            String file = new HeldCall("3f9a0c1b2d4e", "a1b2c3d4e5f6", other, Sha256.hex(other), NOW,
                    NOW.plusSeconds(60)).toJson();

            assertThatThrownBy(() -> HeldCall.parse(file, "f")).hasMessageContaining("call: format must be airlock.call.v1");
        }

        @Test
        void reportsEveryProblemAtOnce() {
            String file = """
                    {"version": 2, "ref": "../../etc", "instance": "A1B2C3D4E5F6", "call": 7,
                     "sha256": "abc", "requested_at": "2026-12-22T10:15:30+01:00",
                     "expires_at": "2026-12-22T09:00:00Z", "extra": true}
                    """;

            assertThatThrownBy(() -> HeldCall.parse(file, "f"))
                    .isInstanceOf(ApprovalFileException.class)
                    .satisfies(e -> assertThat(((ApprovalFileException) e).problems()).containsExactly(
                            "extra: unknown key (expected: call, expires_at, instance, ref, replaces, requested_at, sha256, version)",
                            "version: must be 1",
                            "ref: must be 12 lowercase hex digits",
                            "instance: must be 12 lowercase hex digits",
                            "call: must be text",
                            "sha256: must be 64 lowercase hex digits",
                            "requested_at: must be a UTC time such as 2026-12-22T10:15:30Z"));
        }

        @Test
        void refusesDuplicateKeysAndMissingOnes() {
            assertThatThrownBy(() -> HeldCall.parse("{\"ref\":\"3f9a0c1b2d4e\",\"ref\":\"000000000000\"}", "f"))
                    .hasMessageContaining("not valid JSON: Duplicate Object property \"ref\"");
            assertThatThrownBy(() -> HeldCall.parse("{\"version\":1}", "f"))
                    .hasMessageContaining("ref: missing").hasMessageContaining("sha256: missing");
        }

        @Test
        void refusesAnExpiryThatIsNotAfterTheRequest() {
            String file = new HeldCall("3f9a0c1b2d4e", "a1b2c3d4e5f6", TRANSFER.canonicalJson(), TRANSFER.sha256(), NOW,
                    NOW).toJson();

            assertThatThrownBy(() -> HeldCall.parse(file, "f")).hasMessageContaining("expires_at: must be after requested_at");
        }
    }

    @Nested
    class Display {

        @Test
        void showsArgumentsInPrintableAsciiSoNothingInThemCanDisguiseWhatIsShown() {
            // Escape codes that would erase the line and move up, a right-to-left override that would
            // reverse the text after it, a line break and an accented letter.
            HeldCall call = heldWith("brokerage__transfer", Map.of("memo", "ok\u001b[2K\u001b[1Amoved\u202edlrow\nline",
                    "name", "Zo\u00eb", "amount", new BigDecimal("1E+21")));

            String shown = call.argumentsForDisplay(false);

            assertThat(shown).isEqualTo("{\"amount\":1000000000000000000000,"
                    + "\"memo\":\"ok\\u001B[2K\\u001B[1Amoved\\u202Edlrow\\nline\",\"name\":\"Zo\\u00EB\"}");
            assertThat(shown.chars()).allMatch(c -> c >= 0x20 && c < 0x7f);
        }

        @Test
        void showsArgumentsIndentedOneKeyPerLine() {
            assertThat(held().argumentsForDisplay(true)).isEqualTo("""
                    {
                      "amount": 5000.5,
                      "from_account": "ACC-1001"
                    }""");
        }

        @Test
        void showsAPlainToolNameAsItIsAndAnyOtherEscapedAndQuoted() {
            assertThat(held().toolForDisplay()).isEqualTo("brokerage__transfer");
            assertThat(heldWith("evil\u001b[31m tool", Map.of()).toolForDisplay()).isEqualTo("\"evil\\u001B[31m tool\"");
        }

        private static HeldCall heldWith(String tool, Map<String, Object> arguments) {
            return HeldCall.of("3f9a0c1b2d4e", "a1b2c3d4e5f6", CallFingerprint.of(new ToolCall(tool, arguments)), NOW,
                    Duration.ofHours(1));
        }
    }

    @Nested
    class Decisions {

        @Test
        void isWrittenAsAStableFile() {
            ApprovalDecision decision = ApprovalDecision.on(held(), Verdict.APPROVE, "sampson", NOW.plusSeconds(90));

            assertThat(decision.toJson()).isEqualTo("""
                    {
                      "version" : 1,
                      "ref" : "3f9a0c1b2d4e",
                      "sha256" : "%s",
                      "verdict" : "approve",
                      "decided_at" : "2026-12-22T10:17:00Z",
                      "decided_by" : "sampson"
                    }
                    """.formatted(TRANSFER.sha256()));
            assertThat(ApprovalDecision.parse(decision.toJson(), "f")).isEqualTo(decision);
        }

        @Test
        void isTiedToTheCallThePersonReadNotToTheFingerprintTheFileClaims() {
            // A held call whose sha256 field lies: the decision must carry the fingerprint of the call text.
            HeldCall lying = new HeldCall("3f9a0c1b2d4e", "a1b2c3d4e5f6", TRANSFER.canonicalJson(), "0".repeat(64), NOW,
                    NOW.plusSeconds(60));

            assertThat(ApprovalDecision.on(lying, Verdict.APPROVE, "sampson", NOW).sha256()).isEqualTo(TRANSFER.sha256());
        }

        @Test
        void readsARejection() {
            ApprovalDecision rejection = ApprovalDecision.on(held(), Verdict.REJECT, "sampson", NOW);

            assertThat(ApprovalDecision.parse(rejection.toJson(), "f").verdict()).isEqualTo(Verdict.REJECT);
        }

        @Test
        void refusesAnythingButAPlainVerdictAndAPrintableName() {
            String file = """
                    {"version": 1, "ref": "3f9a0c1b2d4e", "sha256": "%s", "verdict": "yes",
                     "decided_at": "2026-12-22T10:15:30Z", "decided_by": "sampson\\napproved everything"}
                    """.formatted(TRANSFER.sha256());

            assertThatThrownBy(() -> ApprovalDecision.parse(file, "decisions/3f9a0c1b2d4e.json"))
                    .isInstanceOf(ApprovalFileException.class)
                    .satisfies(e -> assertThat(((ApprovalFileException) e).problems()).containsExactly(
                            "verdict: must be approve or reject",
                            "decided_by: must be 1 to 128 printable characters"));
        }
    }
}
