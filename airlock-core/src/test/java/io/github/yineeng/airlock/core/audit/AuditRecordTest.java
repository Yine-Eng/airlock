package io.github.yineeng.airlock.core.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.approval.ApprovalDecision;
import io.github.yineeng.airlock.core.approval.ApprovalDecision.Verdict;
import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.audit.AuditEvent.Approval;
import io.github.yineeng.airlock.core.audit.AuditEvent.ApprovalOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.policy.Decision;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The audit record format: exactly what each record type looks like on disk, how a record is hashed,
 * how outside text is kept on one line, and which lines are refused when read back.
 */
class AuditRecordTest {

    private static final String INSTANCE = "9a8b7c6d5e4f";
    /** A time with more precision than records keep: they keep milliseconds. */
    private static final Instant TIME = Instant.parse("2026-12-23T14:05:09.120456789Z");
    private static final String TIME_TEXT = "2026-12-23T14:05:09.120Z";
    private static final String PREV = "5d".repeat(32);
    private static final String CALL_SHA256 = "e3".repeat(32);

    private static final Start START = new Start("0.1.0", "/srv/airlock/airlock.yaml", "c0".repeat(32),
            "/srv/airlock/policy.yaml", "af".repeat(32), "/srv/airlock/airlock.lock", "1f".repeat(32),
            "/srv/airlock/airlock.approvals/decisions", false, Set.of(Guardrail.LOCKFILE, Guardrail.POLICY),
            3600, 900);

    private static AuditRecord record(long seq, String prev, AuditEvent event) {
        return new AuditRecord(seq, prev, TIME, INSTANCE, event);
    }

    /** The fields every record ends with, in the order RFC 8785 sorts them among the others. */
    private static String tail(long seq, String type) {
        return "\"seq\":" + seq + ",\"time\":\"" + TIME_TEXT + "\",\"type\":\"" + type + "\",\"version\":1}";
    }

    // ---- golden lines ------------------------------------------------------------------------------

    static Stream<Arguments> goldenLines() {
        return Stream.of(
                Arguments.of("start", record(1, AuditRecord.GENESIS, START),
                        "{\"airlock_version\":\"0.1.0\",\"approval_ttl_seconds\":900,"
                                + "\"config\":\"/srv/airlock/airlock.yaml\",\"config_sha256\":\"" + "c0".repeat(32) + "\","
                                + "\"decisions\":\"/srv/airlock/airlock.approvals/decisions\",\"decisions_writable\":false,"
                                + "\"guardrails_writable\":[\"policy\",\"lockfile\"],\"instance\":\"" + INSTANCE + "\","
                                + "\"lockfile\":\"/srv/airlock/airlock.lock\",\"lockfile_sha256\":\"" + "1f".repeat(32) + "\","
                                + "\"policy\":\"/srv/airlock/policy.yaml\",\"policy_sha256\":\"" + "af".repeat(32) + "\","
                                + "\"prev\":\"" + "0".repeat(64) + "\",\"request_ttl_seconds\":3600,"
                                + tail(1, "start")),
                Arguments.of("decision: denied", record(2, PREV, new CallDecision("3f9c2a71b04e",
                                "brokerage__transfer", Decision.DENY, List.of("huge-transfers"),
                                "denied by rule huge-transfers", CALL_SHA256, null)),
                        "{\"approval\":null,\"call_sha256\":\"" + CALL_SHA256 + "\",\"decision\":\"deny\","
                                + "\"instance\":\"" + INSTANCE + "\",\"prev\":\"" + PREV + "\","
                                + "\"reason\":\"denied by rule huge-transfers\",\"ref\":\"3f9c2a71b04e\","
                                + "\"rules\":[\"huge-transfers\"],"
                                + tail(2, "decision").replace("\"type\"", "\"tool\":\"brokerage__transfer\",\"type\"")),
                Arguments.of("decision: not fingerprinted", record(2, PREV, new CallDecision("3f9c2a71b04e",
                                "brokerage__transfer", Decision.DENY, List.of(),
                                "denied because the call cannot be fingerprinted: $.amount: nested too deep", null, null)),
                        "{\"approval\":null,\"call_sha256\":null,\"decision\":\"deny\","
                                + "\"instance\":\"" + INSTANCE + "\",\"prev\":\"" + PREV + "\","
                                + "\"reason\":\"denied because the call cannot be fingerprinted: $.amount: nested too deep\","
                                + "\"ref\":\"3f9c2a71b04e\",\"rules\":[],"
                                + tail(2, "decision").replace("\"type\"", "\"tool\":\"brokerage__transfer\",\"type\"")),
                Arguments.of("decision: approved", record(2, PREV, new CallDecision("3f9c2a71b04e",
                                "brokerage__transfer", Decision.REQUIRE_APPROVAL, List.of("big-transfers"),
                                "requires approval by rule big-transfers", CALL_SHA256,
                                new Approval(ApprovalOutcome.APPROVED, null, "sampson",
                                        Instant.parse("2026-12-23T14:04:30Z")))),
                        "{\"approval\":{\"by\":\"sampson\",\"decided_at\":\"2026-12-23T14:04:30.000Z\","
                                + "\"outcome\":\"approved\",\"replaces\":null},"
                                + "\"call_sha256\":\"" + CALL_SHA256 + "\",\"decision\":\"require_approval\","
                                + "\"instance\":\"" + INSTANCE + "\",\"prev\":\"" + PREV + "\","
                                + "\"reason\":\"requires approval by rule big-transfers\",\"ref\":\"3f9c2a71b04e\","
                                + "\"rules\":[\"big-transfers\"],"
                                + tail(2, "decision").replace("\"type\"", "\"tool\":\"brokerage__transfer\",\"type\"")),
                Arguments.of("decision: held again", record(2, PREV, new CallDecision("7d0e5b8a9c21",
                                "brokerage__transfer", Decision.REQUIRE_APPROVAL, List.of("big-transfers"),
                                "requires approval by rule big-transfers", CALL_SHA256,
                                new Approval(ApprovalOutcome.HELD, "3f9c2a71b04e", null, null))),
                        "{\"approval\":{\"by\":null,\"decided_at\":null,\"outcome\":\"held\","
                                + "\"replaces\":\"3f9c2a71b04e\"},"
                                + "\"call_sha256\":\"" + CALL_SHA256 + "\",\"decision\":\"require_approval\","
                                + "\"instance\":\"" + INSTANCE + "\",\"prev\":\"" + PREV + "\","
                                + "\"reason\":\"requires approval by rule big-transfers\",\"ref\":\"7d0e5b8a9c21\","
                                + "\"rules\":[\"big-transfers\"],"
                                + tail(2, "decision").replace("\"type\"", "\"tool\":\"brokerage__transfer\",\"type\"")),
                Arguments.of("result", record(3, PREV, new CallResult("3f9c2a71b04e", "brokerage__transfer", 2,
                                ResultOutcome.OK, 42)),
                        "{\"decision_seq\":2,\"instance\":\"" + INSTANCE + "\",\"latency_ms\":42,\"outcome\":\"ok\","
                                + "\"prev\":\"" + PREV + "\",\"ref\":\"3f9c2a71b04e\","
                                + tail(3, "result").replace("\"type\"", "\"tool\":\"brokerage__transfer\",\"type\"")),
                Arguments.of("torn", record(4, PREV, new Torn(81234, 117, "a1".repeat(32))),
                        "{\"instance\":\"" + INSTANCE + "\",\"length\":117,\"offset\":81234,"
                                + "\"prev\":\"" + PREV + "\","
                                + tail(4, "torn").replace("\"time\"", "\"sha256\":\"" + "a1".repeat(32) + "\",\"time\"")),
                Arguments.of("stop", record(5, PREV, new Stop()),
                        "{\"instance\":\"" + INSTANCE + "\",\"prev\":\"" + PREV + "\"," + tail(5, "stop")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("goldenLines")
    void eachRecordTypeIsWrittenExactlyAsSpecifiedAndReadBackAsTheSameRecord(String name, AuditRecord record,
            String expected) {
        assertThat(record.line()).isEqualTo(expected);
        assertThat(AuditRecord.parse(expected)).isEqualTo(record);
    }

    // ---- the chain ---------------------------------------------------------------------------------

    @Nested
    class Hashing {

        @Test
        void aRecordsHashIsTheSha256OfItsLinesUtf8Bytes() throws Exception {
            // Non-ASCII text is stored as UTF-8, as RFC 8785 says, and hashed as stored.
            AuditRecord record = record(2, PREV, new CallResult("3f9c2a71b04e", "café__中文", 1, ResultOutcome.OK, 1));
            byte[] bytes = record.line().getBytes(StandardCharsets.UTF_8);

            String expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));

            assertThat(record.line()).contains("\"tool\":\"café__中文\"");
            assertThat(record.hash()).isEqualTo(expected).isEqualTo(AuditRecord.hash(record.line()));
        }

        @Test
        void theFirstRecordFollowsSixtyFourZeros() {
            assertThat(AuditRecord.GENESIS).hasSize(64).matches("0+");
        }

        @Test
        void anyChangeToARecordChangesItsHash() {
            AuditRecord record = record(3, PREV, new CallResult("3f9c2a71b04e", "brokerage__transfer", 2,
                    ResultOutcome.OK, 42));

            assertThat(record(3, PREV, new CallResult("3f9c2a71b04e", "brokerage__transfer", 2, ResultOutcome.OK, 43))
                    .hash()).isNotEqualTo(record.hash());
            assertThat(record(3, "5e".repeat(32), record.event()).hash()).isNotEqualTo(record.hash());
        }
    }

    // ---- what goes into a record -------------------------------------------------------------------

    @Nested
    class Text {

        private static final String FORGED = "\nairlock: decision ref=000000000004 decision=allow";

        @Test
        void outsideTextIsEscapedSoARecordIsAlwaysOneLine() {
            String sneaky = "x" + FORGED + "\r" + Character.toString(0x2028) + Character.toString(0x202E)
                    + Character.toString(0);

            List<AuditRecord> records = List.of(
                    record(1, AuditRecord.GENESIS, new Start(sneaky, sneaky, "c0".repeat(32), sneaky, "af".repeat(32),
                            sneaky, "1f".repeat(32), sneaky, true, Set.of(), 60, 60)),
                    record(2, PREV, new CallDecision("3f9c2a71b04e", sneaky, Decision.REQUIRE_APPROVAL,
                            List.of(sneaky), sneaky, null,
                            new Approval(ApprovalOutcome.REJECTED, null, sneaky, TIME))),
                    record(3, PREV, new CallResult("3f9c2a71b04e", sneaky, 2, ResultOutcome.ERROR, 0)));

            for (AuditRecord record : records) {
                String line = record.line();
                assertThat(line.codePoints()).as(line)
                        .noneMatch(c -> c < 0x20 || c == 0x7f || c == 0x2028 || c == 0x2029 || c == 0x202E);
                assertThat(line).contains("x\\\\nairlock: decision ref=000000000004 decision=allow\\\\r\\\\u2028");
                assertThat(AuditRecord.parse(line)).isEqualTo(record);
            }
        }

        @Test
        void aLongReasonIsCutTo200CharactersAndCuttingAgainChangesNothing() {
            String reason = "é".repeat(250);
            CallDecision decision = new CallDecision("3f9c2a71b04e", "t", Decision.DENY, List.of(), reason, null, null);

            assertThat(decision.reason()).isEqualTo("é".repeat(197) + "...").hasSize(200);
            assertThat(new CallDecision("3f9c2a71b04e", "t", Decision.DENY, List.of(), decision.reason(), null, null))
                    .isEqualTo(decision);
            assertThat(new CallDecision("3f9c2a71b04e", "t", Decision.DENY, List.of(), "é".repeat(200), null, null)
                    .reason()).isEqualTo("é".repeat(200));
        }

        @Test
        void aReasonIsCutAfterEscapingSoItsLengthOnDiskIsBounded() {
            String reason = "\n".repeat(150);
            CallDecision decision = new CallDecision("3f9c2a71b04e", "t", Decision.DENY, List.of(), reason, null, null);

            assertThat(decision.reason()).isEqualTo("\\n".repeat(98) + "\\" + "...").hasSize(200);
        }

        @Test
        void timesAreKeptToTheMillisecondAndAlwaysWrittenWithThreeDigits() {
            AuditRecord onTheSecond = new AuditRecord(5, PREV, Instant.parse("2026-12-23T14:05:09Z"), INSTANCE,
                    new Stop());

            assertThat(record(5, PREV, new Stop()).time()).isEqualTo(Instant.parse(TIME_TEXT));
            assertThat(onTheSecond.line()).contains("\"time\":\"2026-12-23T14:05:09.000Z\"");
        }

        @Test
        void guardrailsWritableIsAlwaysInTheSameOrder() {
            Start start = new Start("0.1.0", "c", "c0".repeat(32), "p", "af".repeat(32), "l", "1f".repeat(32), "d",
                    false, Set.of(Guardrail.LOCKFILE, Guardrail.CONFIG, Guardrail.POLICY), 60, 60);

            assertThat(record(1, AuditRecord.GENESIS, start).line())
                    .contains("\"guardrails_writable\":[\"config\",\"policy\",\"lockfile\"]");
        }
    }

    @Nested
    class Rules {

        @Test
        void fieldsWithAFixedShapeAreChecked() {
            assertThatThrownBy(() -> new AuditRecord(0, PREV, TIME, INSTANCE, new Stop()))
                    .hasMessageStartingWith("seq: must be a whole number from 1");
            assertThatThrownBy(() -> new AuditRecord(1, "5D".repeat(32), TIME, INSTANCE, new Stop()))
                    .hasMessage("prev: must be 64 lowercase hex digits");
            assertThatThrownBy(() -> new AuditRecord(1, PREV, TIME, "9a8b7c6d5e4", new Stop()))
                    .hasMessage("instance: must be 12 lowercase hex digits");
            assertThatThrownBy(() -> new CallResult("3f9c2a71b04e", "t", 2, ResultOutcome.OK, -1))
                    .hasMessageStartingWith("latency_ms: must be a whole number from 0");
            assertThatThrownBy(() -> new CallResult("3f9c2a71b04e", "t", 0, ResultOutcome.OK, 1))
                    .hasMessageStartingWith("decision_seq: must be a whole number from 1");
            assertThatThrownBy(() -> new Torn(0, 0, "a1".repeat(32)))
                    .hasMessageStartingWith("length: must be a whole number from 1");
            // Larger numbers would not survive every JSON reader exactly.
            assertThatThrownBy(() -> new Torn(9_007_199_254_740_992L, 1, "a1".repeat(32)))
                    .hasMessageStartingWith("offset: must be a whole number from 0 to 9007199254740991");
        }

        @Test
        void anApprovalIsGivenExactlyWhenTheCallNeedsOne() {
            Approval held = new Approval(ApprovalOutcome.HELD, null, null, null);

            assertThatThrownBy(() -> new CallDecision("3f9c2a71b04e", "t", Decision.REQUIRE_APPROVAL, List.of(), "r",
                    null, null)).hasMessage("approval: must be given exactly when the decision is require_approval");
            assertThatThrownBy(() -> new CallDecision("3f9c2a71b04e", "t", Decision.ALLOW, List.of(), "r",
                    null, held)).hasMessage("approval: must be given exactly when the decision is require_approval");
        }

        @Test
        void aResultPointsBackToAnEarlierRecord() {
            CallResult result = new CallResult("3f9c2a71b04e", "t", 3, ResultOutcome.OK, 1);

            assertThat(new AuditRecord(4, PREV, TIME, INSTANCE, result).event()).isEqualTo(result);
            assertThatThrownBy(() -> new AuditRecord(3, PREV, TIME, INSTANCE, result))
                    .hasMessage("decision_seq: must be the seq of an earlier record");
            assertThatThrownBy(() -> new AuditRecord(2, PREV, TIME, INSTANCE, result))
                    .hasMessage("decision_seq: must be the seq of an earlier record");
        }

        @Test
        void onlyADecidedApprovalNamesWhoDecidedAndWhen() {
            assertThatThrownBy(() -> new Approval(ApprovalOutcome.APPROVED, null, null, TIME))
                    .hasMessageContaining("by and decided_at are given exactly when");
            assertThatThrownBy(() -> new Approval(ApprovalOutcome.REJECTED, null, "sampson", null))
                    .hasMessageContaining("by and decided_at are given exactly when");
            assertThatThrownBy(() -> new Approval(ApprovalOutcome.WAITING, null, "sampson", TIME))
                    .hasMessageContaining("by and decided_at are given exactly when");
            assertThatThrownBy(() -> new Approval(ApprovalOutcome.APPROVED, "3f9c2a71b04e", "sampson", TIME))
                    .hasMessage("approval.replaces: only a newly held call replaces another");
        }

        @Test
        void aCallIsForwardedWhenAllowedOrApprovedAndOtherwiseNot() {
            assertThat(decision(Decision.ALLOW, null).forwarded()).isTrue();
            assertThat(decision(Decision.DENY, null).forwarded()).isFalse();
            assertThat(decision(Decision.REQUIRE_APPROVAL,
                    new Approval(ApprovalOutcome.APPROVED, null, "sampson", TIME)).forwarded()).isTrue();
            for (ApprovalOutcome outcome : List.of(ApprovalOutcome.HELD, ApprovalOutcome.WAITING, ApprovalOutcome.FULL)) {
                assertThat(decision(Decision.REQUIRE_APPROVAL, new Approval(outcome, null, null, null)).forwarded())
                        .as(outcome.json()).isFalse();
            }
            assertThat(decision(Decision.REQUIRE_APPROVAL,
                    new Approval(ApprovalOutcome.REJECTED, null, "sampson", TIME)).forwarded()).isFalse();
        }

        @Test
        void theApprovalPartRecordsWhatTheApprovalDeskSaid() {
            ApprovalDecision approve = new ApprovalDecision("3f9c2a71b04e", CALL_SHA256, Verdict.APPROVE, TIME,
                    "sampson");
            ApprovalDecision reject = new ApprovalDecision("3f9c2a71b04e", CALL_SHA256, Verdict.REJECT, TIME, "dana");

            assertThat(Approval.of(new ApprovalDesk.Held("3f9c2a71b04e", true, null)))
                    .isEqualTo(new Approval(ApprovalOutcome.HELD, null, null, null));
            assertThat(Approval.of(new ApprovalDesk.Held("7d0e5b8a9c21", true, "3f9c2a71b04e")))
                    .isEqualTo(new Approval(ApprovalOutcome.HELD, "3f9c2a71b04e", null, null));
            assertThat(Approval.of(new ApprovalDesk.Held("3f9c2a71b04e", false, null)))
                    .isEqualTo(new Approval(ApprovalOutcome.WAITING, null, null, null));
            assertThat(Approval.of(new ApprovalDesk.Approved("3f9c2a71b04e", approve)))
                    .isEqualTo(new Approval(ApprovalOutcome.APPROVED, null, "sampson", TIME));
            assertThat(Approval.of(new ApprovalDesk.Rejected("3f9c2a71b04e", reject)))
                    .isEqualTo(new Approval(ApprovalOutcome.REJECTED, null, "dana", TIME));
            assertThat(Approval.of(new ApprovalDesk.Full()))
                    .isEqualTo(new Approval(ApprovalOutcome.FULL, null, null, null));
        }

        private CallDecision decision(Decision decision, Approval approval) {
            return new CallDecision("3f9c2a71b04e", "t", decision, List.of(), "r", null, approval);
        }
    }

    // ---- reading lines back ------------------------------------------------------------------------

    /** A stored result line, to change in the tests below. */
    private static final String RESULT = record(3, PREV, new CallResult("3f9c2a71b04e", "brokerage__transfer", 2,
            ResultOutcome.OK, 42)).line();

    static Stream<Arguments> refusedLines() {
        String approved = record(2, PREV, new CallDecision("3f9c2a71b04e", "t", Decision.REQUIRE_APPROVAL,
                List.of(), "r", null, new Approval(ApprovalOutcome.APPROVED, null, "sampson", TIME))).line();
        String start = record(1, AuditRecord.GENESIS, START).line();
        String notAsWritten = "not written as airlock writes this record";
        return Stream.of(
                Arguments.of("a space after a colon", RESULT.replace("\"latency_ms\":42", "\"latency_ms\": 42"),
                        notAsWritten),
                Arguments.of("keys out of order", RESULT.replace("\"instance\":\"" + INSTANCE + "\",\"latency_ms\":42",
                        "\"latency_ms\":42,\"instance\":\"" + INSTANCE + "\""), notAsWritten),
                Arguments.of("a letter written as an escape", RESULT.replace("brokerage", "\\" + "u0062rokerage"),
                        notAsWritten),
                Arguments.of("a raw line separator, which RFC 8785 allows but airlock escapes",
                        RESULT.replace("brokerage", "broker" + Character.toString(0x2028) + "age"), notAsWritten),
                Arguments.of("a reason longer than airlock keeps", approved.replace("\"reason\":\"r\"",
                        "\"reason\":\"" + "r".repeat(201) + "\""), notAsWritten),
                Arguments.of("a carriage return after the object", RESULT + "\r", notAsWritten),
                Arguments.of("a second value after the object", RESULT + "{}", "not valid JSON"),
                Arguments.of("a duplicate key", RESULT.replace("\"latency_ms\":42", "\"latency_ms\":42,\"latency_ms\":42"),
                        "not valid JSON"),
                Arguments.of("an empty line", "", "not valid JSON"),
                Arguments.of("a list", "[" + RESULT + "]", "not a JSON object"),
                Arguments.of("no version", RESULT.replace(",\"version\":1", ""), "version: must be a whole number"),
                Arguments.of("the version as text", RESULT.replace("\"version\":1", "\"version\":\"1\""),
                        "version: must be a whole number"),
                Arguments.of("an unknown type", RESULT.replace("\"type\":\"result\"", "\"type\":\"note\""),
                        "type: unknown type 'note'"),
                Arguments.of("a missing key", RESULT.replace("\"latency_ms\":42,", ""), "missing key(s): latency_ms"),
                Arguments.of("an extra key", RESULT.replace("{", "{\"amount\":5000,"), "unexpected key(s): amount"),
                Arguments.of("a number as a decimal", RESULT.replace("\"latency_ms\":42", "\"latency_ms\":42.0"),
                        "latency_ms: must be a whole number"),
                Arguments.of("a flag as text", start.replace("\"decisions_writable\":false",
                        "\"decisions_writable\":\"false\""), "decisions_writable: must be true or false"),
                Arguments.of("an unknown guardrail", start.replace("[\"policy\",", "[\"secrets\","),
                        "guardrails_writable: each must be config, policy or lockfile"),
                Arguments.of("an unknown outcome", RESULT.replace("\"outcome\":\"ok\"", "\"outcome\":\"failed\""),
                        "outcome: must be one of ok, error, unknown"),
                Arguments.of("an uppercase ref", RESULT.replace("3f9c2a71b04e", "3F9C2A71B04E"),
                        "ref: must be 12 lowercase hex digits"),
                Arguments.of("a time without milliseconds", RESULT.replace(TIME_TEXT, "2026-12-23T14:05:09Z"),
                        "time: must be a UTC time"),
                Arguments.of("an impossible date", RESULT.replace(TIME_TEXT, "2026-02-30T14:05:09.120Z"),
                        "time: must be a UTC time"),
                Arguments.of("a result pointing at itself", RESULT.replace("\"decision_seq\":2", "\"decision_seq\":3"),
                        "decision_seq: must be the seq of an earlier record"),
                Arguments.of("an approval without who approved", approved.replace("\"by\":\"sampson\"", "\"by\":null"),
                        "approval: by and decided_at are given exactly when"),
                Arguments.of("an approval with an extra key", approved.replace("{\"by\"", "{\"note\":1,\"by\""),
                        "approval: unexpected key(s): note"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refusedLines")
    void aLineThatIsNotExactlyARecordAsAirlockWritesItIsRefused(String name, String line, String problem) {
        assertThatThrownBy(() -> AuditRecord.parse(line))
                .isInstanceOfSatisfying(AuditFormatException.class, e -> assertThat(e.unsupportedVersion()).isFalse())
                .hasMessageContaining(problem);
    }

    @Test
    void storedBytesAreReadAsStrictUtf8AndGiveBackTheSameBytes() {
        AuditRecord record = record(2, PREV, new CallResult("3f9c2a71b04e", "café__中文", 1, ResultOutcome.OK, 1));

        assertThat(AuditRecord.parse(record.bytes())).isEqualTo(record);
        assertThat(record.bytes()).isEqualTo(record.line().getBytes(StandardCharsets.UTF_8));
    }

    static Stream<Arguments> refusedBytes() {
        byte[] good = RESULT.getBytes(StandardCharsets.UTF_8);
        int at = RESULT.indexOf("brokerage");
        return Stream.of(
                // A byte that can never start a character.
                Arguments.of("a stray continuation byte", splice(good, at, new byte[] {(byte) 0x80}), "not valid UTF-8"),
                // "/" written in two bytes instead of one: decoders that accept it let one text have two encodings.
                Arguments.of("an overlong encoding", splice(good, at, new byte[] {(byte) 0xC0, (byte) 0xAF}),
                        "not valid UTF-8"),
                // Half of a surrogate pair, encoded on its own.
                Arguments.of("an encoded lone surrogate",
                        splice(good, at, new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80}), "not valid UTF-8"),
                Arguments.of("a character cut short", splice(good, at, new byte[] {(byte) 0xE4, (byte) 0xB8}),
                        "not valid UTF-8"),
                Arguments.of("a line over the limit", new byte[AuditRecord.MAX_LINE_BYTES + 1],
                        "longer than 65536 bytes"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("refusedBytes")
    void storedBytesThatAreNotStrictUtf8OrTooLongAreRefused(String name, byte[] line, String problem) {
        assertThatThrownBy(() -> AuditRecord.parse(line))
                .isInstanceOf(AuditFormatException.class)
                .hasMessage(problem);
    }

    private static byte[] splice(byte[] bytes, int at, byte[] inserted) {
        byte[] out = new byte[bytes.length + inserted.length];
        System.arraycopy(bytes, 0, out, 0, at);
        System.arraycopy(inserted, 0, out, at, inserted.length);
        System.arraycopy(bytes, at, out, at + inserted.length, bytes.length - at);
        return out;
    }

    @Test
    void aRecordOfAnotherFormatVersionIsReportedAsUnsupportedNotAsDamaged() {
        assertThatThrownBy(() -> AuditRecord.parse(RESULT.replace("\"version\":1", "\"version\":2")))
                .isInstanceOfSatisfying(AuditFormatException.class, e -> assertThat(e.unsupportedVersion()).isTrue())
                .hasMessage("version 2 is not supported (this airlock reads version 1)");
    }

    @Test
    void textFromARefusedLineIsEscapedInTheMessage() {
        String line = RESULT.replace("{", "{\"x\\nairlock: decision ref=000000000004\":1,");

        assertThatThrownBy(() -> AuditRecord.parse(line))
                .hasMessage("unexpected key(s): x\\nairlock: decision ref=000000000004");
    }
}
