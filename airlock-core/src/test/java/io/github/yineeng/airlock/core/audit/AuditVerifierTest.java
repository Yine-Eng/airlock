package io.github.yineeng.airlock.core.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.audit.AuditEvent.Approval;
import io.github.yineeng.airlock.core.audit.AuditEvent.ApprovalOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.audit.AuditReport.Outcome;
import io.github.yineeng.airlock.core.policy.Decision;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The audit log verifier: an intact log, every kind of tampering, torn lines, results that do not
 * fit their decisions, unknown format versions, and checking a log that is being written.
 */
class AuditVerifierTest {

    private static final String A = "aaaaaaaaaaaa";
    private static final String B = "bbbbbbbbbbbb";
    private static final Instant TIME = Instant.parse("2026-12-24T10:00:00Z");

    @TempDir
    Path folder;

    private Path file;

    @BeforeEach
    void setUp() {
        file = folder.resolve(AuditLog.FILE_NAME);
    }

    // ---- building logs -----------------------------------------------------------------------------

    private static CallDecision allow(String ref, String tool) {
        return new CallDecision(ref, tool, Decision.ALLOW, List.of(), "allowed by default", "e3".repeat(32), null);
    }

    private static CallDecision deny(String ref, String tool) {
        return new CallDecision(ref, tool, Decision.DENY, List.of("no"), "denied by rule no", "e3".repeat(32), null);
    }

    private static CallResult result(String ref, String tool, long decisionSeq) {
        return new CallResult(ref, tool, decisionSeq, ResultOutcome.OK, 12);
    }

    /** One record to put in a log, written by an airlock instance. */
    private record Entry(String instance, AuditEvent event) {
    }

    private static Entry by(String instance, AuditEvent event) {
        return new Entry(instance, event);
    }

    /** The lines of a correctly chained log holding these records, in order. */
    private static List<byte[]> chain(List<Entry> entries) {
        List<byte[]> lines = new ArrayList<>();
        String prev = AuditRecord.GENESIS;
        for (Entry entry : entries) {
            AuditRecord record = new AuditRecord(lines.size() + 1, prev, TIME, entry.instance(), entry.event());
            lines.add(record.bytes());
            prev = record.hash();
        }
        return lines;
    }

    /** A typical session: start, an allowed call and its result, a denied call, a held call, stop. */
    private static List<Entry> session() {
        return new ArrayList<>(List.of(
                by(A, AuditLogChild.START),
                by(A, allow("000000000001", "brokerage__quote")),
                by(A, result("000000000001", "brokerage__quote", 2)),
                by(A, deny("000000000002", "brokerage__transfer")),
                by(A, new CallDecision("000000000003", "brokerage__transfer", Decision.REQUIRE_APPROVAL,
                        List.of("big"), "requires approval by rule big", "e4".repeat(32),
                        new Approval(ApprovalOutcome.HELD, null, null, null))),
                by(A, new Stop())));
    }

    private void write(List<byte[]> lines) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] line : lines) {
            out.writeBytes(line);
            out.write('\n');
        }
        Files.write(file, out.toByteArray());
    }

    private List<byte[]> lines() throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        List<byte[]> lines = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == '\n') {
                lines.add(Arrays.copyOfRange(bytes, start, i));
                start = i + 1;
            }
        }
        return lines;
    }

    private static byte[] text(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private AuditReport verify() throws IOException {
        return AuditVerifier.verify(folder, null);
    }

    private AuditReport verify(AuditHead expected) throws IOException {
        return AuditVerifier.verify(folder, expected);
    }

    private static AuditHead headOf(List<byte[]> lines, int seq) {
        return new AuditHead(seq, ChainCheck.sha256(lines.get(seq - 1)));
    }

    // ---- an intact log -----------------------------------------------------------------------------

    @Test
    void anIntactLogIsReportedWithItsCountsAndHead() throws Exception {
        List<byte[]> lines = chain(session());
        write(lines);

        AuditReport report = verify();

        assertThat(report.outcome()).isEqualTo(Outcome.INTACT);
        assertThat(report.problem()).isNull();
        assertThat(report.records()).isEqualTo(6);
        assertThat(report.starts()).isEqualTo(1);
        assertThat(report.stops()).isEqualTo(1);
        assertThat(report.sealed()).isZero();
        assertThat(report.head()).isEqualTo(headOf(lines, 6));
        assertThat(report.notes()).isEmpty();
        assertThat(verify(headOf(lines, 3)).outcome()).isEqualTo(Outcome.INTACT);
    }

    @Test
    void aLogWrittenByTheRealWriterAcrossRestartsIsIntact() throws Exception {
        AuditLog first = AuditLog.open(folder, A, AuditLogChild.START, notice -> { });
        AuditRecord decision = first.append(allow("000000000001", "t"));
        first.append(result("000000000001", "t", decision.seq()));
        first.stop();
        AuditLog second = AuditLog.open(folder, B, AuditLogChild.START, notice -> { });
        second.append(deny("000000000002", "t"));
        second.stop();

        AuditReport report = verify();

        assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
        assertThat(report.records()).isEqualTo(7);
        assertThat(report.starts()).isEqualTo(2);
        assertThat(report.notes()).isEmpty();
    }

    @Test
    void aMissingLogCannotBeChecked() {
        assertThatThrownBy(this::verify).isInstanceOf(NoSuchFileException.class);
    }

    // ---- tampering ---------------------------------------------------------------------------------

    @Nested
    class Tampering {

        private List<byte[]> original;

        @BeforeEach
        void writeSession() throws IOException {
            original = chain(session());
            write(original);
        }

        private AuditReport after(List<byte[]> changed) throws IOException {
            write(changed);
            return verify();
        }

        @Test
        void aValueChangedInStandardFormIsFoundByTheNextRecordsPrev() throws Exception {
            List<byte[]> lines = lines();
            lines.set(1, text(text(lines.get(1)).replace("brokerage__quote", "brokerage__trade")));

            AuditReport report = after(lines);

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 3 (byte ").contains("record 3: prev does not match");
        }

        @Test
        void anEditThatBreaksTheStandardFormIsFoundAtThatLine() throws Exception {
            List<byte[]> lines = lines();
            lines.set(3, text(text(lines.get(3)).replace("\"decision\":\"deny\"", "\"decision\": \"deny\"")));

            AuditReport report = after(lines);

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 4 (byte ")
                    .contains("is not a record as airlock writes it: not written as airlock writes this record");
        }

        @Test
        void aDeletedRecordLeavesAGapInTheSeqs() throws Exception {
            List<byte[]> lines = lines();
            lines.remove(2);

            AuditReport report = after(lines);

            assertThat(report.problem()).startsWith("line 3 (byte ").contains("has seq 4 where 3 was expected");
        }

        @Test
        void swappedRecordsAreOutOfOrder() throws Exception {
            List<byte[]> lines = lines();
            byte[] third = lines.get(2);
            lines.set(2, lines.get(3));
            lines.set(3, third);

            assertThat(after(lines).problem()).contains("has seq 4 where 3 was expected");
        }

        @Test
        void anInsertedRecordIsFound() throws Exception {
            List<byte[]> lines = lines();
            // A copy of record 3's place: right seq and prev for there, but then record 4 no longer fits.
            AuditRecord forged = new AuditRecord(3, ChainCheck.sha256(lines.get(1)), TIME, A,
                    deny("000000000009", "brokerage__transfer"));
            lines.add(2, forged.bytes());

            AuditReport report = after(lines);

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 4 (byte ").contains("has seq 3 where 4 was expected");
        }

        @Test
        void aRecordInsertedWithEverythingAfterItRewrittenPassesAloneButNotAgainstASavedHead() throws Exception {
            List<Entry> forged = session();
            forged.add(3, by(A, deny("000000000009", "brokerage__transfer")));

            AuditReport alone = after(chain(forged));
            AuditReport anchored = verify(headOf(original, 6));

            // The limit of any hash chain: a full rewrite is a valid chain. An anchor kept elsewhere catches it.
            assertThat(alone.outcome()).isEqualTo(Outcome.INTACT);
            assertThat(anchored.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(anchored.problem()).startsWith("record 6 has hash ")
                    .endsWith("not the expected head's " + headOf(original, 6).sha256()
                            + ": the log was rewritten up to there");
        }

        @Test
        void recordsCutFromTheEndPassAloneButNotAgainstASavedHead() throws Exception {
            AuditReport alone = after(original.subList(0, 4));
            AuditReport anchored = verify(headOf(original, 6));

            assertThat(alone.outcome()).isEqualTo(Outcome.INTACT);
            assertThat(anchored.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(anchored.problem())
                    .isEqualTo("the log ends at record 4, before the expected head 6: records were cut from the end");
        }

        @Test
        void aLastRecordChangedPassesAloneButNotAgainstASavedHead() throws Exception {
            List<byte[]> lines = lines();
            lines.set(4, text(text(lines.get(4)).replace("requires approval by rule big",
                    "requires approval by rule small")));

            assertThat(after(lines.subList(0, 5)).outcome()).isEqualTo(Outcome.INTACT);
            assertThat(verify(headOf(original, 5)).problem()).startsWith("record 5 has hash ");
        }

        @Test
        void aLogCutMidLineIsUnfinishedNotIntact() throws Exception {
            byte[] all = Files.readAllBytes(file);
            int cut = all.length - 20;
            Files.write(file, Arrays.copyOf(all, cut));
            int lastStart = text(Arrays.copyOf(all, cut)).lastIndexOf('\n') + 1;

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.UNFINISHED);
            assertThat(report.problem()).isEqualTo("the last line, line 6 (byte " + lastStart + "), has no line"
                    + " break and no torn record seals it (" + (cut - lastStart) + " bytes): a writer may have"
                    + " stopped mid-write, which is not proof of tampering");
            assertThat(report.records()).isEqualTo(5);
        }

        @Test
        void aVeryLongLineThatNothingSealsIsDamage() throws Exception {
            List<byte[]> lines = lines();
            lines.add(2, new byte[AuditRecord.MAX_LINE_BYTES * 2]);

            assertThat(after(lines).problem()).isEqualTo("line 3 (byte " + (original.get(0).length
                    + original.get(1).length + 2) + ") is longer than 65536 bytes and no torn record seals it");
        }

        @Test
        void textTakenFromADamagedLineIsEscapedInTheReport() throws Exception {
            List<byte[]> lines = lines();
            lines.set(1, text(text(lines.get(1)).replace("{", "{\"x" + Character.toString(0x2028)
                    + "airlock: forged\":1,")));

            AuditReport report = after(lines);

            assertThat(report.problem()).contains("unexpected key(s): x\\u2028airlock: forged")
                    .doesNotContain(Character.toString(0x2028));
        }
    }

    // ---- torn lines --------------------------------------------------------------------------------

    @Nested
    class TornLines {

        /** A log with a half-written line, sealed by a real writer. Returns the fragment's offset. */
        private long sealed(byte[] fragment) throws Exception {
            AuditLog.open(folder, A, AuditLogChild.START, notice -> { }).append(allow("000000000001", "t"));
            long offset = Files.size(file);
            Files.write(file, fragment, StandardOpenOption.APPEND);
            AuditLog.open(folder, B, AuditLogChild.START, notice -> { });
            return offset;
        }

        @Test
        void aSealedLineIsCheckedByItsBytesAndCounted() throws Exception {
            sealed(text("{\"approval\":null,\"call"));

            AuditReport report = verify();

            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
            assertThat(report.sealed()).isEqualTo(1);
            assertThat(report.records()).isEqualTo(4);
        }

        @Test
        void aSealedLineIsNeverReadAsARecordEvenWhenItLooksLikeOne() throws Exception {
            // A whole result record for a call that does not exist. Read as a record it would be damage.
            AuditRecord lookalike = new AuditRecord(3, "5d".repeat(32), TIME, A, result("000000000009", "t", 1));
            sealed(lookalike.bytes());

            AuditReport report = verify();

            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
            assertThat(report.sealed()).isEqualTo(1);
        }

        @Test
        void aSealedLineLongerThanAnyRecordIsHashedWithoutBeingHeldInMemory() throws Exception {
            byte[] fragment = new byte[AuditRecord.MAX_LINE_BYTES * 4];
            Arrays.fill(fragment, (byte) 'x');
            sealed(fragment);

            AuditReport report = verify();

            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
            assertThat(report.sealed()).isEqualTo(1);
        }

        @Test
        void aSealedLineWhoseBytesChangedIsDamage() throws Exception {
            long offset = sealed(text("{\"approval\":null,\"call"));
            List<byte[]> lines = lines();
            lines.set(2, text("{\"approval\":null,\"CALL"));
            write(lines);

            assertThat(verify().problem()).isEqualTo("line 4 (byte " + (offset + 23) + ") seals the line at byte "
                    + offset + ", but that line's bytes have changed since");
        }

        @Test
        void aSealedLineOfAnotherLengthIsDamage() throws Exception {
            long offset = sealed(text("{\"approval\":null,\"call"));
            List<byte[]> lines = lines();
            lines.set(2, text("{\"approval\":null,\"call_sha"));
            write(lines);

            assertThat(verify().problem()).isEqualTo("line 4 (byte " + (offset + 27) + ") seals 22 bytes at byte "
                    + offset + ", but the line there has 26");
        }

        @Test
        void aTornRecordNamingTheWrongOffsetSealsNothing() throws Exception {
            // A chain that is valid apart from the torn record's offset: the half-line is then unsealed.
            byte[] fragment = text("{\"approval\":null,\"call");
            List<byte[]> head = chain(List.of(by(A, AuditLogChild.START)));
            long offset = head.get(0).length + 1;
            AuditRecord torn = new AuditRecord(2, ChainCheck.sha256(head.get(0)), TIME, B,
                    new Torn(offset + 1, fragment.length, ChainCheck.sha256(fragment)));
            write(List.of(head.get(0), fragment, torn.bytes()));

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 2 (byte " + offset + ") is not a record as airlock writes"
                    + " it: not valid JSON");
        }

        @Test
        void aTornRecordWithNoHalfLineBeforeItIsDamage() throws Exception {
            List<byte[]> head = chain(List.of(by(A, AuditLogChild.START)));
            AuditRecord torn = new AuditRecord(2, ChainCheck.sha256(head.get(0)), TIME, B,
                    new Torn(3, 5, "a1".repeat(32)));
            write(List.of(head.get(0), torn.bytes()));

            assertThat(verify().problem()).isEqualTo("line 2 (byte " + (head.get(0).length + 1) + ") is a torn"
                    + " record for byte 3, but no unsealed line starts there just before it");
        }

        @Test
        void aTornRecordCannotSealAwayARealRecordWithoutNamingItsExactBytes() throws Exception {
            // Naming the start record's offset makes it a candidate half-line, checked by bytes only.
            List<byte[]> head = chain(List.of(by(A, AuditLogChild.START)));
            AuditRecord torn = new AuditRecord(1, AuditRecord.GENESIS, TIME, B, new Torn(0, 5, "a1".repeat(32)));
            write(List.of(head.get(0), torn.bytes()));

            assertThat(verify().problem()).isEqualTo("line 2 (byte " + (head.get(0).length + 1) + ") seals 5 bytes"
                    + " at byte 0, but the line there has " + head.get(0).length);
        }
    }

    // ---- results -----------------------------------------------------------------------------------

    @Nested
    class Results {

        private AuditReport with(List<Entry> entries) throws IOException {
            write(chain(entries));
            return verify();
        }

        @Test
        void aResultNamingARecordThatIsNotADecisionIsDamage() throws Exception {
            AuditReport report = with(List.of(by(A, AuditLogChild.START), by(A, result("000000000001", "t", 1))));

            assertThat(report.problem()).endsWith("the result in record 2, names record 1, which is not a decision");
        }

        @Test
        void aResultForACallThatWasNotForwardedIsDamage() throws Exception {
            AuditReport report = with(List.of(by(A, AuditLogChild.START), by(A, deny("000000000001", "t")),
                    by(A, result("000000000001", "t", 2))));

            assertThat(report.problem()).endsWith("names record 2, a decision whose call was not forwarded");
        }

        @Test
        void aResultForAHeldCallIsDamage() throws Exception {
            AuditReport report = with(List.of(by(A, AuditLogChild.START),
                    by(A, new CallDecision("000000000001", "t", Decision.REQUIRE_APPROVAL, List.of(), "r",
                            "e3".repeat(32), new Approval(ApprovalOutcome.WAITING, null, null, null))),
                    by(A, result("000000000001", "t", 2))));

            assertThat(report.problem()).endsWith("names record 2, a decision whose call was not forwarded");
        }

        @Test
        void aResultThatDoesNotMatchItsDecisionIsDamage() throws Exception {
            List<Entry> start = List.of(by(A, AuditLogChild.START), by(B, AuditLogChild.START),
                    by(A, allow("000000000001", "t")));
            for (Entry wrong : List.of(by(A, result("000000000002", "t", 3)), by(A, result("000000000001", "u", 3)),
                    by(B, result("000000000001", "t", 3)))) {
                List<Entry> entries = new ArrayList<>(start);
                entries.add(wrong);

                assertThat(with(entries).problem()).as(wrong.toString()).endsWith("does not match the call decided"
                        + " in record 3 (ref, tool or airlock instance differ)");
            }
        }

        @Test
        void aSecondResultForOneCallIsDamage() throws Exception {
            AuditReport report = with(List.of(by(A, AuditLogChild.START), by(A, allow("000000000001", "t")),
                    by(A, result("000000000001", "t", 2)), by(A, result("000000000001", "t", 2))));

            assertThat(report.problem()).endsWith("the result in record 4, is a second result for the call decided"
                    + " in record 2");
        }

        @Test
        void anApprovedCallMayHaveItsResultAndDecisionsInBetweenFromOtherAirlocks() throws Exception {
            AuditReport report = with(List.of(by(A, AuditLogChild.START), by(B, AuditLogChild.START),
                    by(A, new CallDecision("000000000001", "t", Decision.REQUIRE_APPROVAL, List.of(), "r",
                            "e3".repeat(32), new Approval(ApprovalOutcome.APPROVED, null, "sampson", TIME))),
                    by(B, deny("000000000002", "t")), by(A, result("000000000001", "t", 3)),
                    by(A, new Stop()), by(B, new Stop())));

            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
            assertThat(report.notes()).isEmpty();
        }

        @Test
        void aForwardedCallWithNoResultIsANoteNeverDamage() throws Exception {
            AuditReport stoppedAirlock = with(List.of(by(A, AuditLogChild.START), by(A, allow("000000000001", "t")),
                    by(A, new Stop())));

            assertThat(stoppedAirlock.outcome()).isEqualTo(Outcome.INTACT);
            assertThat(stoppedAirlock.notes()).containsExactly(
                    "the call decided in record 2 (ref 000000000001, tool t) was forwarded but has no result record");
        }

        @Test
        void aCallStillRunningInALiveLogIsANoteNeverDamage() throws Exception {
            AuditReport live = with(List.of(by(A, AuditLogChild.START), by(A, allow("000000000001", "t"))));

            assertThat(live.outcome()).isEqualTo(Outcome.INTACT);
            assertThat(live.notes()).containsExactly(
                    "the call decided in record 2 (ref 000000000001, tool t) has no result yet: it may still be"
                            + " running, or airlock " + A + " stopped without a stop record",
                    "airlock " + A + " started in record 1 and has no stop record: it is still running, or it was"
                            + " killed or crashed");
        }
    }

    // ---- what airlock instances can have written ----------------------------------------------------

    @Nested
    class Instances {

        private AuditReport with(List<Entry> entries) throws IOException {
            write(chain(entries));
            return verify();
        }

        @Test
        void anEmptyLogHasNoRecordsWhichIsNotIntact() throws Exception {
            Files.write(file, new byte[0]);

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.NO_RECORDS);
            assertThat(report.problem()).isEqualTo("the log has no records");
            assertThat(report.head()).isNull();
            // Against a saved head, an emptied log is records cut from the end.
            assertThat(verify(new AuditHead(3, "5d".repeat(32))).outcome()).isEqualTo(Outcome.DAMAGED);
        }

        @Test
        void aRecordFromAnAirlockThatNeverStartedIsDamage() throws Exception {
            for (AuditEvent event : List.of(allow("000000000001", "t"), new Stop())) {
                AuditReport report = with(List.of(by(A, AuditLogChild.START), by(B, event)));

                assertThat(report.outcome()).as(event.type()).isEqualTo(Outcome.DAMAGED);
                assertThat(report.problem()).as(event.type()).endsWith(", record 2: airlock " + B + " has no start"
                        + " record before it, so it could not have written this " + event.type() + " record");
            }
        }

        @Test
        void aLogThatDoesNotBeginWithAStartIsDamage() throws Exception {
            AuditReport report = with(List.of(by(A, allow("000000000001", "t"))));

            assertThat(report.problem()).isEqualTo("line 1 (byte 0), record 1: airlock " + A + " has no start record"
                    + " before it, so it could not have written this decision record");
        }

        @Test
        void aRecordFromAnAirlockThatAlreadyStoppedIsDamage() throws Exception {
            List<Entry> stoppedWithACall = List.of(by(A, AuditLogChild.START), by(A, allow("000000000001", "t")),
                    by(A, new Stop()));
            for (AuditEvent late : List.of(deny("000000000002", "t"), result("000000000001", "t", 2), new Stop())) {
                List<Entry> entries = new ArrayList<>(stoppedWithACall);
                entries.add(by(A, late));

                assertThat(with(entries).problem()).as(late.type()).endsWith(", record 4: airlock " + A
                        + " stopped in record 3, so it could not have written this " + late.type() + " record");
            }
        }

        @Test
        void anAirlockStartsOnlyOnceEvenAfterItStopped() throws Exception {
            AuditReport twice = with(List.of(by(A, AuditLogChild.START), by(A, AuditLogChild.START)));
            AuditReport again = with(List.of(by(A, AuditLogChild.START), by(A, new Stop()), by(A, AuditLogChild.START)));

            assertThat(twice.problem()).endsWith(", record 2: airlock " + A + " starts a second time (it started in"
                    + " record 1)");
            assertThat(again.problem()).endsWith(", record 3: airlock " + A + " starts a second time (it started in"
                    + " record 1)");
        }

        @Test
        void aTornRecordMayComeJustBeforeTheStartOfTheAirlockThatWroteIt() throws Exception {
            // As a real writer does when it finds a half-written line on starting.
            AuditLog.open(folder, A, AuditLogChild.START, notice -> { });
            Files.write(file, text("{\"half"), StandardOpenOption.APPEND);
            AuditLog.open(folder, B, AuditLogChild.START, notice -> { });

            AuditReport report = verify();

            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
            assertThat(report.sealed()).isEqualTo(1);
        }

        /** A log with a half-written line sealed by B's torn record, then the given records. */
        private AuditReport tornByBThen(List<Entry> before, List<Entry> after) throws IOException {
            List<byte[]> lines = new ArrayList<>(chain(before));
            byte[] fragment = text("{\"half");
            long offset = lines.stream().mapToLong(line -> line.length + 1).sum();
            AuditRecord torn = new AuditRecord(lines.size() + 1, ChainCheck.sha256(lines.get(lines.size() - 1)), TIME,
                    B, new Torn(offset, fragment.length, ChainCheck.sha256(fragment)));
            lines.add(fragment);
            lines.add(torn.bytes());
            String prev = torn.hash();
            long seq = torn.seq();
            for (Entry entry : after) {
                AuditRecord record = new AuditRecord(++seq, prev, TIME, entry.instance(), entry.event());
                lines.add(record.bytes());
                prev = record.hash();
            }
            write(lines);
            return verify();
        }

        @Test
        void aTornRecordFromAnAirlockThatNeverStartedIsFineWhereverItIsAndNeedsNothingAfterIt() throws Exception {
            // A power cut can keep the torn record a starting airlock wrote and lose its start record.
            List<Entry> aRunning = List.of(by(A, AuditLogChild.START));

            assertThat(tornByBThen(aRunning, List.of(by(B, AuditLogChild.START))).outcome()).isEqualTo(Outcome.INTACT);
            assertThat(tornByBThen(aRunning, List.of(by(A, deny("000000000001", "t")))).outcome())
                    .isEqualTo(Outcome.INTACT);
            assertThat(tornByBThen(aRunning, List.of()).outcome()).isEqualTo(Outcome.INTACT);
            // B may still start later; what it may never do is write anything else without starting.
            assertThat(tornByBThen(aRunning, List.of(by(A, deny("000000000001", "t")), by(B, AuditLogChild.START),
                    by(B, deny("000000000002", "t")))).outcome()).isEqualTo(Outcome.INTACT);
            assertThat(tornByBThen(aRunning, List.of(by(B, deny("000000000001", "t")))).problem())
                    .endsWith(": airlock " + B + " has no start record before it, so it could not have written this"
                            + " decision record");
        }

        @Test
        void aTornRecordFromARunningAirlockIsFineButNotFromAStoppedOne() throws Exception {
            assertThat(tornByBThen(List.of(by(B, AuditLogChild.START)), List.of(by(B, new Stop()))).outcome())
                    .isEqualTo(Outcome.INTACT);
            assertThat(tornByBThen(List.of(by(B, AuditLogChild.START), by(B, new Stop())), List.of()).problem())
                    .endsWith(": airlock " + B + " stopped in record 2, so it could not have written this torn record");
        }
    }

    // ---- power cuts while a starting airlock seals a half-written line -----------------------------

    @Nested
    class PowerCuts {

        /**
         * A log whose last line was left half-written, and the bytes the next airlock appends when it
         * opens it: a line break ending the half-line, the torn record sealing it, and its start
         * record, all in one write.
         */
        private record Opening(byte[] before, byte[] batch, int tornEnd) {
        }

        private Opening opening(Path where) throws Exception {
            Path log = where.resolve(AuditLog.FILE_NAME);
            AuditLog first = AuditLog.open(where, A, AuditLogChild.START, notice -> { });
            first.append(allow("000000000001", "t"));
            Files.write(log, text("{\"approval\":null,\"call"), StandardOpenOption.APPEND);
            byte[] before = Files.readAllBytes(log);
            AuditLog.open(where, B, AuditLogChild.START, notice -> { });
            byte[] after = Files.readAllBytes(log);
            byte[] batch = Arrays.copyOfRange(after, before.length, after.length);
            assertThat(batch[0]).isEqualTo((byte) '\n');
            int tornEnd = 1;
            while (batch[tornEnd] != '\n') {
                tornEnd++;
            }
            assertThat(text(Arrays.copyOfRange(batch, 1, tornEnd))).contains("\"type\":\"torn\"");
            return new Opening(before, batch, tornEnd);
        }

        /** The log as a power cut leaves it if only the first {@code kept} bytes of the batch reached the disk. */
        private Path cutAt(Opening opening, int kept, Path where) throws IOException {
            Files.createDirectories(where);
            Path log = where.resolve(AuditLog.FILE_NAME);
            byte[] bytes = Arrays.copyOf(opening.before(), opening.before().length + kept);
            System.arraycopy(opening.batch(), 0, bytes, opening.before().length, kept);
            Files.write(log, bytes);
            return where;
        }

        @Test
        void aCutRightAfterTheTornRecordIsNotTamperingAndStaysSoAfterARestart() throws Exception {
            Opening opening = opening(folder.resolve("source"));
            Path cut = cutAt(opening, opening.tornEnd() + 1, folder.resolve("cut"));
            assertThat(AuditVerifier.verify(cut, null).outcome()).isEqualTo(Outcome.INTACT);

            AuditLog.open(cut, "cccccccccccc", AuditLogChild.START, notice -> { });

            AuditReport report = AuditVerifier.verify(cut, null);
            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
        }

        @Test
        void aCutPartWayThroughTheStartRecordIsNotTamperingAndStaysSoAfterARestart() throws Exception {
            Opening opening = opening(folder.resolve("source"));
            Path cut = cutAt(opening, opening.tornEnd() + 40, folder.resolve("cut"));
            assertThat(AuditVerifier.verify(cut, null).outcome()).isEqualTo(Outcome.UNFINISHED);

            AuditLog.open(cut, "cccccccccccc", AuditLogChild.START, notice -> { });

            AuditReport report = AuditVerifier.verify(cut, null);
            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT);
            assertThat(report.sealed()).isEqualTo(2);
        }

        @Test
        void aCutAtAnyByteIsNeverDamageExceptWhereTheSealItselfWasCut() throws Exception {
            Opening opening = opening(folder.resolve("source"));
            for (int kept = 0; kept <= opening.batch().length; kept++) {
                Path cut = cutAt(opening, kept, folder.resolve("cut-" + kept));
                AuditReport crashed = AuditVerifier.verify(cut, null);
                // The documented case (ADR 0013): the half-line got its line break, but its torn record
                // did not get all of its own. The half-line is then a complete line that is not a
                // record, which nothing seals: airlock refuses to start, and verify reports damage.
                boolean sealCut = kept >= 1 && kept <= opening.tornEnd();
                if (sealCut) {
                    assertThat(crashed.outcome()).as("kept %d", kept).isEqualTo(Outcome.DAMAGED);
                    int keptNow = kept;
                    assertThatThrownBy(() -> AuditLog.open(cut, "cccccccccccc", AuditLogChild.START, notice -> { }))
                            .as("kept %d", keptNow).isInstanceOf(AuditWriteException.class);
                    continue;
                }
                assertThat(crashed.outcome()).as("kept %d: %s", kept, crashed.problem())
                        .isIn(Outcome.INTACT, Outcome.UNFINISHED);

                AuditLog.open(cut, "cccccccccccc", AuditLogChild.START, notice -> { });

                AuditReport restarted = AuditVerifier.verify(cut, null);
                assertThat(restarted.outcome()).as("kept %d: %s", kept, restarted.problem()).isEqualTo(Outcome.INTACT);
            }
        }
    }

    // ---- unknown format versions -------------------------------------------------------------------

    @Nested
    class UnknownVersions {

        /** A record of format version 2 that follows {@code prev}: what a newer airlock might write. */
        private byte[] version2(long seq, String prev) {
            return text("{\"future\":true,\"instance\":\"" + B + "\",\"prev\":\"" + prev + "\",\"seq\":" + seq
                    + ",\"type\":\"note\",\"version\":2}");
        }

        @Test
        void aNewerRecordWithAnIntactChainAroundItLeavesTheRestUnchecked() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            byte[] newer = version2(3, ChainCheck.sha256(lines.get(1)));
            lines.add(newer);
            // A later record written by the newer airlock, following the newer record.
            lines.add(new AuditRecord(4, ChainCheck.sha256(newer), TIME, B, deny("000000000002", "t")).bytes());
            write(lines);

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.UNSUPPORTED);
            assertThat(report.problem()).isEqualTo("line 3 (byte " + (lines.get(0).length + lines.get(1).length + 2)
                    + "): version 2 is not supported (this airlock reads version 1); the chain was checked to the"
                    + " end of the log, but what the records say was not checked from there on");
            // The chain was followed to the end, so the head is the last record and can be pinned.
            assertThat(report.records()).isEqualTo(4);
            assertThat(report.head()).isEqualTo(headOf(lines, 4));
            assertThat(verify(headOf(lines, 4)).outcome()).isEqualTo(Outcome.UNSUPPORTED);
            assertThat(verify(new AuditHead(4, "5d".repeat(32))).outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(verify(new AuditHead(5, "5d".repeat(32))).problem())
                    .isEqualTo("the log ends at record 4, before the expected head 5: records were cut from the end");
            // A call or airlock left open there may be closed in the unchecked part: no notes.
            assertThat(report.notes()).isEmpty();
        }

        @Test
        void aNewerRecordAtTheEndWithAnIntactChainIsUnsupported() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            lines.add(version2(3, ChainCheck.sha256(lines.get(1))));
            write(lines);

            assertThat(verify().outcome()).isEqualTo(Outcome.UNSUPPORTED);
        }

        @Test
        void aNewerRecordWhosePrevDoesNotFitIsDamageNotUnsupported() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            lines.add(version2(3, "5d".repeat(32)));
            write(lines);

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 3 (byte ")
                    .endsWith(", record 3: prev does not match the hash of the record before it: a record was"
                            + " changed, removed, added or moved");
        }

        @Test
        void aNewerRecordThatTheNextLineDoesNotFollowIsDamage() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            lines.add(version2(3, ChainCheck.sha256(lines.get(1))));
            lines.add(new AuditRecord(4, "5d".repeat(32), TIME, B, deny("000000000002", "t")).bytes());
            write(lines);

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 4 (byte ")
                    .contains(", record 4: prev does not match the hash of the record before it");
        }

        /** The session's lines with record 3 edited and marked version 2, as someone hiding the edit would. */
        private List<byte[]> editedAndMarkedNewer() {
            List<byte[]> lines = new ArrayList<>(chain(session()));
            lines.set(2, text(text(lines.get(2)).replace("\"latency_ms\":12", "\"latency_ms\":13")
                    .replace("\"version\":1", "\"version\":2")));
            return lines;
        }

        @Test
        void anEditHiddenByANewerVersionAndARemovedPrevOnTheNextLineIsDamage() throws Exception {
            List<byte[]> lines = editedAndMarkedNewer();
            String next = text(lines.get(3));
            lines.set(3, text(next.replaceFirst("\"prev\":\"[0-9a-f]{64}\",", "")));
            write(lines);

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 4 (byte ").endsWith(" has no readable prev, which every"
                    + " version of the record format keeps: the line was changed");
        }

        @Test
        void anEditHiddenByANewerVersionAndAGarbledPrevOnTheNextLineIsDamage() throws Exception {
            for (String garbled : List.of("\"prev\":\"garbage\",", "\"prev\":12,", "\"prev\":null,")) {
                List<byte[]> lines = editedAndMarkedNewer();
                lines.set(3, text(text(lines.get(3)).replaceFirst("\"prev\":\"[0-9a-f]{64}\",", garbled)));
                write(lines);

                AuditReport report = verify();

                assertThat(report.outcome()).as(garbled).isEqualTo(Outcome.DAMAGED);
                assertThat(report.problem()).as(garbled).startsWith("line 4 (byte ");
            }
        }

        @Test
        void anEditHiddenByANewerVersionAndAGarbledLineAfterItIsDamage() throws Exception {
            List<byte[]> lines = editedAndMarkedNewer();
            lines.set(3, text("this is not a record"));
            write(lines);

            assertThat(verify().problem()).startsWith("line 4 (byte ").endsWith(" has no readable seq, which every"
                    + " version of the record format keeps: the line was changed");
        }

        @Test
        void damageFarAfterANewerRecordIsStillFound() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            byte[] newer = version2(3, ChainCheck.sha256(lines.get(1)));
            lines.add(newer);
            String prev = ChainCheck.sha256(newer);
            for (long seq = 4; seq <= 8; seq++) {
                byte[] line = version2(seq, prev);
                lines.add(line);
                prev = ChainCheck.sha256(line);
            }
            write(lines);
            assertThat(verify().outcome()).isEqualTo(Outcome.UNSUPPORTED);

            // Record 6 is removed: 7 follows 5.
            lines.remove(5);
            write(lines);

            AuditReport report = verify();
            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 6 (byte ").endsWith(" has seq 7 where 6 was expected: a"
                    + " record was removed, added or moved");
        }

        @Test
        void aLineWithTwoPrevsAfterANewerRecordCannotBeRead() throws Exception {
            // Two readers could pick different prevs; airlock picks neither.
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            byte[] newer = version2(3, ChainCheck.sha256(lines.get(1)));
            lines.add(newer);
            lines.add(text("{\"prev\":\"" + "5d".repeat(32) + "\",\"prev\":\"" + ChainCheck.sha256(newer)
                    + "\",\"seq\":4,\"version\":2}"));
            write(lines);

            assertThat(verify().problem()).startsWith("line 4 (byte ").contains(" has no readable seq");
        }

        @Test
        void aHalfWrittenLineAfterANewerRecordIsStillSealedByItsBytes() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            byte[] newer = version2(3, ChainCheck.sha256(lines.get(1)));
            lines.add(newer);
            byte[] fragment = text("{\"half\":");
            long offset = lines.stream().mapToLong(line -> line.length + 1).sum();
            lines.add(fragment);
            // Sealed by a torn record of the newer version.
            lines.add(text("{\"length\":" + fragment.length + ",\"offset\":" + offset + ",\"prev\":\""
                    + ChainCheck.sha256(newer) + "\",\"seq\":4,\"sha256\":\"" + ChainCheck.sha256(fragment)
                    + "\",\"type\":\"torn\",\"version\":2}"));
            write(lines);

            AuditReport intact = verify();
            assertThat(intact.outcome()).as(intact.problem()).isEqualTo(Outcome.UNSUPPORTED);
            assertThat(intact.sealed()).isEqualTo(1);

            lines.set(3, text("{\"HALF\":"));
            write(lines);
            assertThat(verify().problem()).endsWith("seals the line at byte " + offset
                    + ", but that line's bytes have changed since");
        }

        @Test
        void aHalfWrittenLineSealedWhereTheNewerVersionBeginsIsSealedToo() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session().subList(0, 2)));
            byte[] fragment = text("{\"half\":");
            long offset = lines.stream().mapToLong(line -> line.length + 1).sum();
            lines.add(fragment);
            lines.add(text("{\"length\":" + fragment.length + ",\"offset\":" + offset + ",\"prev\":\""
                    + ChainCheck.sha256(lines.get(1)) + "\",\"seq\":3,\"sha256\":\"" + ChainCheck.sha256(fragment)
                    + "\",\"type\":\"torn\",\"version\":2}"));
            write(lines);

            AuditReport report = verify();

            assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.UNSUPPORTED);
            assertThat(report.sealed()).isEqualTo(1);
            assertThat(report.problem()).startsWith("line 4 (byte ");
        }

        @Test
        void aRecordWhoseVersionWasChangedToHideAnEditIsDamage() throws Exception {
            List<byte[]> lines = new ArrayList<>(chain(session()));
            lines.set(2, text(text(lines.get(2)).replace("\"version\":1", "\"version\":2")));
            write(lines);

            AuditReport report = verify();

            assertThat(report.outcome()).isEqualTo(Outcome.DAMAGED);
            assertThat(report.problem()).startsWith("line 4 (byte ");
        }
    }

    // ---- checking a live log -----------------------------------------------------------------------

    @Test
    void checkingWhileTwoWritersAppendNeverReportsDamage() throws Exception {
        AuditLog first = AuditLog.open(folder, A, AuditLogChild.START, notice -> { });
        AuditLog second = AuditLog.open(folder, B, AuditLogChild.START, notice -> { });
        AtomicBoolean writing = new AtomicBoolean(true);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        List<Future<?>> writers = new ArrayList<>();
        for (AuditLog log : List.of(first, second)) {
            writers.add(pool.submit(() -> {
                for (int i = 0; i < 150; i++) {
                    AuditRecord decision = log.append(allow("000000000001", "t" + i));
                    log.append(result("000000000001", "t" + i, decision.seq()));
                }
                return null;
            }));
        }
        List<AuditReport> reports = new CopyOnWriteArrayList<>();
        Thread checker = new Thread(() -> {
            while (writing.get()) {
                try {
                    reports.add(verify());
                } catch (IOException e) {
                    throw new IllegalStateException(e);
                }
            }
        });
        checker.start();
        for (Future<?> writer : writers) {
            writer.get(60, TimeUnit.SECONDS);
        }
        writing.set(false);
        checker.join();
        pool.shutdown();

        assertThat(reports).hasSizeGreaterThan(3);
        assertThat(reports).allSatisfy(report ->
                assertThat(report.outcome()).as(report.problem()).isEqualTo(Outcome.INTACT));
        assertThat(verify().records()).isEqualTo(2 + 600);
    }

    @Test
    void aLogLockedByAWriterForTheWholeTimeCannotBeChecked() throws Exception {
        AuditLog.open(folder, A, AuditLogChild.START, notice -> { });
        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread holder = new Thread(() -> {
            try (AuditLock.Held held = AuditLock.acquire(folder.resolve(AuditLog.LOCK_NAME), Duration.ofSeconds(5))) {
                locked.countDown();
                release.await();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        holder.start();
        locked.await();
        try {
            assertThatThrownBy(() -> AuditVerifier.verify(folder, null, Duration.ofMillis(200)))
                    .isInstanceOf(IOException.class)
                    .hasMessage("the audit log stayed busy for 200 ms, so it could not be read as it stood at one moment");
        } finally {
            release.countDown();
            holder.join();
        }
    }

    @Test
    void aCopiedLogWithNoLockFileCanStillBeChecked() throws Exception {
        write(chain(session()));
        assertThat(folder.resolve(AuditLog.LOCK_NAME)).doesNotExist();

        assertThat(verify().outcome()).isEqualTo(Outcome.INTACT);
    }

    // ---- heads -------------------------------------------------------------------------------------

    @Test
    void aHeadIsWrittenAsSeqColonHashAndReadBack() {
        AuditHead head = new AuditHead(1532, "9f".repeat(32));

        assertThat(head.toString()).isEqualTo("1532:" + "9f".repeat(32));
        assertThat(AuditHead.parse(head.toString())).isEqualTo(head);
        for (String bad : List.of("", "1532", ":" + "9f".repeat(32), "x:" + "9f".repeat(32), "0:" + "9f".repeat(32),
                "1532:" + "9F".repeat(32), "1532:abc", "-1:" + "9f".repeat(32))) {
            assertThatThrownBy(() -> AuditHead.parse(bad)).as(bad).isInstanceOf(IllegalArgumentException.class);
        }
    }
}
