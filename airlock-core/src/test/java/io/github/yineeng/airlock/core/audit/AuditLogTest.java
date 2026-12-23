package io.github.yineeng.airlock.core.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.audit.AuditWriteException.Kind;
import io.github.yineeng.airlock.core.policy.Decision;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The audit log writer in one JVM: continuing the chain, sealing half-written lines, refusing a log
 * that was tampered with under it, the lock, and failures part way through a write. Several real
 * processes are in {@link AuditLogProcessTest}.
 */
class AuditLogTest {

    private static final String ME = "aaaaaaaaaaaa";
    private static final String OTHER = "bbbbbbbbbbbb";
    private static final Start START = new Start("0.1.0", "/srv/airlock/airlock.yaml", "c0".repeat(32),
            "/srv/airlock/policy.yaml", "af".repeat(32), "/srv/airlock/airlock.lock", "1f".repeat(32),
            "/srv/airlock/airlock.approvals/decisions", false, Set.of(), 3600, 900);
    private static final Duration SHORT = Duration.ofMillis(300);

    @TempDir
    Path folder;

    private Path file;
    private final List<String> notices = new CopyOnWriteArrayList<>();
    private final TestClock clock = new TestClock(Instant.parse("2026-12-23T14:05:09.120Z"));

    @BeforeEach
    void setUp() {
        file = folder.resolve(AuditLog.FILE_NAME);
    }

    private AuditLog open(String instance) throws AuditWriteException {
        return AuditLog.open(folder, instance, START, notices::add, clock, SHORT, AuditLog.DIRECT);
    }

    private static CallDecision allow(String tool) {
        return new CallDecision("3f9c2a71b04e", tool, Decision.ALLOW, List.of(), "allowed by default", "e3".repeat(32),
                null);
    }

    private byte[] bytes() throws IOException {
        return Files.readAllBytes(file);
    }

    // ---- the chain ---------------------------------------------------------------------------------

    @Nested
    class Chain {

        @Test
        void aNewLogBeginsWithTheStartRecordAndSaysItIsNew() throws Exception {
            AuditLog log = open(ME);

            AuditRecord start = new AuditRecord(1, AuditRecord.GENESIS, clock.instant(), ME, START);
            assertThat(new String(bytes(), StandardCharsets.UTF_8)).isEqualTo(start.line() + "\n");
            assertThat(log.file()).isEqualTo(file);
            assertThat(notices).containsExactly("new audit log at " + file
                    + " (if there was one before, it was deleted or moved)");
        }

        @Test
        void eachRecordFollowsTheHashOfThePreviousLinesBytesOnDisk() throws Exception {
            AuditLog log = open(ME);
            // Non-ASCII text, so a hash of decoded text instead of stored bytes would differ.
            AuditRecord decision = log.append(allow("café__中文"));
            AuditRecord result = log.append(new CallResult("3f9c2a71b04e", "café__中文", decision.seq(),
                    ResultOutcome.OK, 42));
            AuditRecord stop = log.stop();

            List<AuditRecord> records = ChainCheck.intact(file);
            assertThat(records).containsExactly(records.get(0), decision, result, stop);
            assertThat(records).extracting(AuditRecord::seq).containsExactly(1L, 2L, 3L, 4L);
            assertThat(stop.event()).isEqualTo(new Stop());
        }

        @Test
        void aLaterAirlockContinuesTheChainWithoutSayingTheLogIsNew() throws Exception {
            open(ME).stop();
            notices.clear();

            AuditRecord decision = open(OTHER).append(allow("t"));

            List<AuditRecord> records = ChainCheck.intact(file);
            assertThat(records).extracting(r -> r.event().type())
                    .containsExactly("start", "stop", "start", "decision");
            assertThat(decision.seq()).isEqualTo(4);
            assertThat(records.get(2).instance()).isEqualTo(OTHER);
            assertThat(notices).isEmpty();
        }

        @Test
        void recordsFromAnotherWriterInBetweenAreContinuedFrom() throws Exception {
            AuditLog mine = open(ME);
            AuditLog theirs = open(OTHER);

            mine.append(allow("a"));
            theirs.append(allow("b"));
            AuditRecord last = mine.append(allow("c"));

            assertThat(ChainCheck.intact(file)).extracting(AuditRecord::instance)
                    .containsExactly(ME, OTHER, ME, OTHER, ME);
            assertThat(last.seq()).isEqualTo(5);
        }

        @Test
        void aClockThatGoesBackwardsIsWrittenAsItIsBecauseSeqGivesTheOrder() throws Exception {
            AuditLog log = open(ME);
            clock.set(Instant.parse("2026-12-23T13:00:00Z"));

            AuditRecord earlier = log.append(allow("t"));

            assertThat(earlier.time()).isEqualTo(Instant.parse("2026-12-23T13:00:00Z"));
            assertThat(ChainCheck.intact(file)).extracting(AuditRecord::seq).containsExactly(1L, 2L);
        }

        @Test
        void manyThreadsAndTwoWritersInOneJvmNeverMixRecords() throws Exception {
            AuditLog first = open(ME);
            AuditLog second = open(OTHER);
            int threads = 8;
            int each = 50;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CountDownLatch go = new CountDownLatch(1);
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                AuditLog log = t % 2 == 0 ? first : second;
                String prefix = "thread" + t + "-";
                done.add(pool.submit(() -> {
                    go.await();
                    for (int i = 0; i < each; i++) {
                        log.append(allow(prefix + i));
                    }
                    return null;
                }));
            }
            go.countDown();
            for (Future<?> future : done) {
                future.get(60, TimeUnit.SECONDS);
            }
            pool.shutdown();

            List<AuditRecord> records = ChainCheck.intact(file);
            assertThat(records).hasSize(2 + threads * each);
            for (int t = 0; t < threads; t++) {
                String prefix = "thread" + t + "-";
                // Every record of every thread, once each and in the order that thread wrote them.
                assertThat(records.stream().map(AuditRecord::event).filter(CallDecision.class::isInstance)
                        .map(e -> ((CallDecision) e).tool()).filter(tool -> tool.startsWith(prefix)))
                        .containsExactlyElementsOf(Stream.iterate(0, i -> i + 1).limit(each).map(i -> prefix + i)
                                .toList());
            }
        }

        @Test
        void onlyDecisionsAndResultsAreAddedByAppendAndNothingAfterStop() throws Exception {
            AuditLog log = open(ME);

            assertThatThrownBy(() -> log.append(START)).isInstanceOf(IllegalArgumentException.class);
            assertThatThrownBy(() -> log.append(new Torn(0, 1, "a1".repeat(32))))
                    .isInstanceOf(IllegalArgumentException.class);
            log.stop();
            assertThatThrownBy(() -> log.append(allow("t"))).isInstanceOf(IllegalStateException.class);
            assertThatThrownBy(log::stop).isInstanceOf(IllegalStateException.class);
            assertThat(ChainCheck.intact(file)).hasSize(2);
        }
    }

    // ---- half-written lines ------------------------------------------------------------------------

    @Nested
    class HalfWrittenLines {

        @Test
        void aHalfWrittenLineFoundAtStartIsKeptAndSealed() throws Exception {
            open(ME).append(allow("t"));
            byte[] fragment = "{\"approval\":null,\"call_sha".getBytes(StandardCharsets.UTF_8);
            long offset = Files.size(file);
            Files.write(file, fragment, StandardOpenOption.APPEND);
            byte[] before = bytes();
            notices.clear();

            open(OTHER);

            byte[] after = bytes();
            // Everything that was there is still there, byte for byte, and a line break ends the fragment.
            assertThat(Arrays.copyOf(after, before.length)).isEqualTo(before);
            assertThat(after[before.length]).isEqualTo((byte) '\n');
            List<AuditRecord> records = ChainCheck.intact(file);
            assertThat(records).extracting(r -> r.event().type()).containsExactly("start", "decision", "torn", "start");
            assertThat(records.get(2).event())
                    .isEqualTo(new Torn(offset, fragment.length, ChainCheck.sha256(fragment)));
            assertThat(records.get(2).prev()).isEqualTo(records.get(1).hash());
            assertThat(notices).containsExactly("sealed a half-written line at byte " + offset + " of " + file
                    + " (" + fragment.length + " bytes, left by a writer that stopped mid-write)");
        }

        @Test
        void aHalfWrittenLineLeftWhileRunningIsSealedBeforeTheNextRecord() throws Exception {
            // Another process crashed mid-write between two of this airlock's records.
            AuditLog log = open(ME);
            Files.write(file, "{\"seq\":".getBytes(StandardCharsets.UTF_8), StandardOpenOption.APPEND);

            log.append(allow("t"));

            assertThat(ChainCheck.intact(file)).extracting(r -> r.event().type())
                    .containsExactly("start", "torn", "decision");
        }

        @Test
        void aFileThatIsOnlyAHalfWrittenLineStartsTheChainWithItsSeal() throws Exception {
            // The very first write was cut short.
            byte[] fragment = "{\"airlock_version\":".getBytes(StandardCharsets.UTF_8);
            Files.write(file, fragment);

            open(ME);

            List<AuditRecord> records = ChainCheck.intact(file);
            assertThat(records.get(0).event()).isEqualTo(new Torn(0, fragment.length, ChainCheck.sha256(fragment)));
            assertThat(records.get(0).prev()).isEqualTo(AuditRecord.GENESIS);
            assertThat(records.get(1).event()).isEqualTo(START);
        }

        @Test
        void aWholeRecordMissingOnlyItsLineBreakIsSealedNotTrusted() throws Exception {
            // A valid record without its line break may be a write that stopped one byte short: it
            // is not part of the chain, and the seal names its bytes.
            AuditLog log = open(ME);
            AuditRecord forged = new AuditRecord(2, ChainCheck.intact(file).get(0).hash(), clock.instant(), OTHER,
                    allow("t"));
            Files.write(file, forged.bytes(), StandardOpenOption.APPEND);

            AuditRecord next = log.append(allow("u"));

            List<AuditRecord> records = ChainCheck.intact(file);
            assertThat(records).extracting(r -> r.event().type()).containsExactly("start", "torn", "decision");
            assertThat(next.seq()).isEqualTo(3);
        }
    }

    // ---- a log that cannot be continued ------------------------------------------------------------

    static Stream<Arguments> invalidLastLines() {
        AuditRecord start = new AuditRecord(1, AuditRecord.GENESIS, Instant.parse("2026-12-23T14:05:09.120Z"), ME,
                START);
        String line = start.line();
        return Stream.of(
                Arguments.of("not JSON", "garbage".getBytes(StandardCharsets.UTF_8), "not valid JSON"),
                Arguments.of("an empty line", new byte[0], "not valid JSON"),
                Arguments.of("a record edited by hand", line.replace("\"seq\":1", "\"seq\": 1")
                        .getBytes(StandardCharsets.UTF_8), "not written as airlock writes this record"),
                Arguments.of("a newer format version", line.replace("\"version\":1", "\"version\":2")
                        .getBytes(StandardCharsets.UTF_8), "version 2 is not supported"),
                // JSON does not allow a raw control character inside text.
                Arguments.of("a raw control character", line.replace("0.1.0", "0.1.\u0000").getBytes(StandardCharsets.UTF_8),
                        "not valid JSON"),
                Arguments.of("bytes that are not UTF-8", splice(line.getBytes(StandardCharsets.UTF_8), (byte) 0xFF),
                        "not valid UTF-8"),
                Arguments.of("a line far too long", new byte[AuditRecord.MAX_LINE_BYTES * 3],
                        "longer than 65536 bytes"));
    }

    private static byte[] splice(byte[] bytes, byte inserted) {
        byte[] out = Arrays.copyOf(bytes, bytes.length + 1);
        System.arraycopy(bytes, 10, out, 11, bytes.length - 10);
        out[10] = inserted;
        return out;
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("invalidLastLines")
    void airlockRefusesToStartOnALogWhoseLastCompleteLineIsNotARecordAndChangesNothing(String name, byte[] line,
            String problem) throws Exception {
        open(ME);
        Files.write(file, line, StandardOpenOption.APPEND);
        Files.write(file, new byte[] {'\n'}, StandardOpenOption.APPEND);
        byte[] before = bytes();

        assertThatThrownBy(() -> open(OTHER))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.BROKEN))
                .hasMessageStartingWith("the last line of the audit log " + file + " (at byte ")
                .hasMessageContaining("is not a record airlock can continue from: " + problem);
        assertThat(bytes()).isEqualTo(before);
    }

    @Test
    void anInvalidLastLineFoundWhileRunningBreaksTheLog() throws Exception {
        AuditLog log = open(ME);
        Files.write(file, "{}\n".getBytes(StandardCharsets.UTF_8), StandardOpenOption.APPEND);

        assertThatThrownBy(() -> log.append(allow("t")))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.BROKEN))
                .hasMessageContaining("is not a record airlock can continue from");
    }

    // ---- tampering under a running airlock ---------------------------------------------------------

    @Nested
    class TamperedWhileRunning {

        private AuditLog log;

        @BeforeEach
        void writeSome() throws Exception {
            log = open(ME);
            log.append(allow("t"));
        }

        private void assertBrokenAndUntouched(String problem) throws IOException {
            byte[] before = Files.exists(file) ? bytes() : null;

            assertThatThrownBy(() -> log.append(allow("next")))
                    .isInstanceOfSatisfying(AuditWriteException.class,
                            e -> assertThat(e.kind()).isEqualTo(Kind.BROKEN))
                    .hasMessageContaining(problem);
            // Nothing more is written, and the refusal lasts.
            assertThat(Files.exists(file) ? bytes() : null).isEqualTo(before);
            assertThatThrownBy(() -> log.append(allow("later")))
                    .isInstanceOfSatisfying(AuditWriteException.class,
                            e -> assertThat(e.kind()).isEqualTo(Kind.BROKEN))
                    .hasMessageStartingWith("the audit log stopped taking records earlier: ")
                    .hasMessageContaining(problem);
            assertThat(Files.exists(file) ? bytes() : null).isEqualTo(before);
        }

        @Test
        void aLogCutShortIsNotWrittenTo() throws Exception {
            byte[] all = bytes();
            Files.write(file, Arrays.copyOf(all, all.length - 1));

            assertBrokenAndUntouched("is shorter than when this airlock last wrote to it");
        }

        @Test
        void aLogCutBackToAWholeEarlierRecordIsNotWrittenTo() throws Exception {
            // Still a valid chain on its own, so only the writer's memory of its last record catches it.
            List<String> lines = Files.readAllLines(file);
            Files.writeString(file, lines.get(0) + "\n");

            assertBrokenAndUntouched("is shorter than when this airlock last wrote to it");
        }

        @Test
        void aDeletedLogIsNeverCreatedAgain() throws Exception {
            Files.delete(file);

            assertBrokenAndUntouched("is gone: it was deleted or moved");
            assertThat(file).doesNotExist();
        }

        @Test
        void aRecordRewrittenWithItsHashesRecomputedIsNotWrittenTo() throws Exception {
            // A whole new valid chain of the same length: the chain alone cannot tell.
            List<AuditRecord> records = ChainCheck.intact(file);
            AuditRecord first = records.get(0);
            AuditRecord forged = new AuditRecord(2, first.hash(), records.get(1).time(), ME, allow("u"));
            Files.writeString(file, first.line() + "\n" + forged.line() + "\n");
            assertThat(Files.size(file)).isEqualTo(first.line().length() + forged.line().length() + 2);

            assertBrokenAndUntouched("no longer holds record 2 where this airlock wrote it");
        }

        @Test
        void aLogReplacedByAnotherFileIsNotWrittenTo() throws Exception {
            byte[] longer = new byte[(int) Files.size(file) + 100];
            Arrays.fill(longer, (byte) '\n');
            Files.write(file, longer);

            assertBrokenAndUntouched("no longer holds record 2 where this airlock wrote it");
        }
    }

    // ---- the lock ----------------------------------------------------------------------------------

    @Test
    void aRecordWaitingTooLongForTheLockIsNotWrittenAndTheLogStaysUsable() throws Exception {
        AuditLog log = open(ME);
        byte[] before = bytes();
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

        long started = System.nanoTime();
        assertThatThrownBy(() -> log.append(allow("t")))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.NOT_WRITTEN))
                .hasMessage("the audit log's lock (" + folder.resolve(AuditLog.LOCK_NAME) + ") stayed busy for 300 ms,"
                        + " so nothing was written");
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isGreaterThanOrEqualTo(SHORT);
        assertThat(bytes()).isEqualTo(before);

        release.countDown();
        holder.join();
        assertThat(log.append(allow("t")).seq()).isEqualTo(2);
        assertThat(ChainCheck.intact(file)).hasSize(2);
    }

    @Test
    void aRecordTooLongToWriteIsRefusedAndTheLogStaysUsable() throws Exception {
        AuditLog log = open(ME);
        byte[] before = bytes();

        assertThatThrownBy(() -> log.append(allow("t".repeat(AuditRecord.MAX_LINE_BYTES))))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.NOT_WRITTEN))
                .hasMessageStartingWith("the decision record is ")
                .hasMessageEndingWith("bytes, more than the 65536 a record may have");
        assertThat(bytes()).isEqualTo(before);
        assertThat(log.append(allow("t")).seq()).isEqualTo(2);
    }

    // ---- a write that fails ------------------------------------------------------------------------

    @Test
    void aWriteThatFailsPartWayBreaksTheLogAndTheNextWriterSealsWhatWasWritten() throws Exception {
        AuditLog running = open(ME);
        AuditLog failing = AuditLog.open(folder, OTHER, START, notices::add, clock, SHORT, halfThenFailAfterFirst());
        long sizeBefore = Files.size(file);

        assertThatThrownBy(() -> failing.append(allow("t")))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.BROKEN))
                .hasMessage("writing to the audit log " + file + " failed, perhaps part way: IOException: No space"
                        + " left on device (the next airlock to start seals anything half-written)");
        byte[] halfWritten = bytes();
        assertThat(halfWritten.length).isGreaterThan((int) sizeBefore);
        assertThat(halfWritten[halfWritten.length - 1]).isNotEqualTo((byte) '\n');
        // The failed writer takes no more records, even once the disk has room again.
        assertThatThrownBy(() -> failing.append(allow("t")))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.BROKEN));
        assertThat(bytes()).isEqualTo(halfWritten);

        running.append(allow("after"));

        List<AuditRecord> records = ChainCheck.intact(file);
        assertThat(records).extracting(r -> r.event().type()).containsExactly("start", "start", "torn", "decision");
        assertThat(((Torn) records.get(2).event()).offset()).isEqualTo(sizeBefore);
    }

    /** Writes the first batch (the start record) normally, then half of each batch before failing. */
    private static AuditLog.Output halfThenFailAfterFirst() {
        int[] writes = {0};
        return (channel, bytes, position) -> {
            if (writes[0]++ == 0) {
                AuditLog.DIRECT.write(channel, bytes, position);
                return;
            }
            ByteBuffer half = bytes.duplicate();
            half.limit(bytes.position() + bytes.remaining() / 2);
            AuditLog.DIRECT.write(channel, half, position);
            throw new IOException("No space left on device");
        };
    }

    @Test
    void anAuditFolderThatCannotBeCreatedMeansAirlockDoesNotStart() throws Exception {
        Path notAFolder = folder.resolve("taken");
        Files.writeString(notAFolder, "a file where the folder should be");

        assertThatThrownBy(() -> AuditLog.open(notAFolder.resolve("audit"), ME, START, notices::add))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.BROKEN))
                .hasMessageStartingWith("could not create the audit folder ");
    }

    /** A clock the test can set, backwards too. */
    private static final class TestClock extends Clock {
        private volatile Instant now;

        TestClock(Instant now) {
            this.now = now;
        }

        void set(Instant now) {
            this.now = now;
        }

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            throw new UnsupportedOperationException();
        }
    }
}
