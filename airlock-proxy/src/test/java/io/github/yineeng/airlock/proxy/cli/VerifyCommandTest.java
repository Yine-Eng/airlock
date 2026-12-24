package io.github.yineeng.airlock.proxy.cli;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditLog;
import io.github.yineeng.airlock.core.audit.AuditRecord;
import io.github.yineeng.airlock.core.policy.Decision;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code airlock verify}, run in-process on logs written by the real writer. */
class VerifyCommandTest {

    private static final Start START = new Start("0.1.0", "/srv/airlock.yaml", "c0".repeat(32), "/srv/policy.yaml",
            "c1".repeat(32), "/srv/airlock.lock", "c2".repeat(32), "/srv/airlock.approvals/decisions", false,
            Set.of(), 3600, 900);

    @TempDir
    Path dir;

    private Path folder;
    private Path file;
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    @BeforeEach
    void setUp() {
        folder = dir.resolve("airlock.audit");
        file = folder.resolve(AuditLog.FILE_NAME);
    }

    private int verify(String... args) {
        out.reset();
        err.reset();
        CliIo io = new CliIo(null, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), Clock.systemUTC(), "test");
        List<String> all = new ArrayList<>(List.of("verify"));
        all.addAll(Arrays.asList(args));
        return AirlockCli.commandLine(io).execute(all.toArray(String[]::new));
    }

    private List<String> out() {
        return out.toString(StandardCharsets.UTF_8).lines().toList();
    }

    private String err() {
        return err.toString(StandardCharsets.UTF_8);
    }

    /** A run of airlock that makes one allowed call, records its result and stops. Returns its stop record. */
    private AuditRecord session(String instance) throws Exception {
        AuditLog log = AuditLog.open(folder, instance, START, notice -> { });
        AuditRecord decision = log.append(allow("000000000001"));
        log.append(new CallResult("000000000001", "brokerage__quote", decision.seq(), ResultOutcome.OK, 5));
        return log.stop();
    }

    private static CallDecision allow(String ref) {
        return new CallDecision(ref, "brokerage__quote", Decision.ALLOW, List.of("quotes"), "allowed by rule quotes",
                "e3".repeat(32), null);
    }

    private static String head(AuditRecord record) {
        return record.seq() + ":" + record.hash();
    }

    // ---- outcomes and exit codes --------------------------------------------------------------------

    @Test
    void anIntactLogExitsZeroAndPrintsItsHeadToSave() throws Exception {
        session("aaaaaaaaaaaa");
        AuditRecord last = session("bbbbbbbbbbbb");

        assertThat(verify("--folder", folder.toString())).isZero();

        assertThat(out()).containsExactly(
                "airlock: the audit log " + file + " is intact: 8 records, 2 starts, 2 stops",
                "airlock: head " + head(last) + " (save it; pass it as --expect-head next time to find a log cut"
                        + " at the end or rewritten)");
        assertThat(err()).isEmpty();
    }

    @Test
    void theConfigNamesTheAuditFolderNextToIt() throws Exception {
        session("aaaaaaaaaaaa");

        // The config is not read, only its name used: it need not even exist.
        assertThat(verify("--config", dir.resolve("airlock.yaml").toString())).isZero();
        assertThat(out().get(0)).startsWith("airlock: the audit log " + file + " is intact: ");
    }

    @Test
    void aDamagedLogExitsOneAndSaysWhereWithoutOfferingAHead() throws Exception {
        session("aaaaaaaaaaaa");
        String text = Files.readString(file);
        Files.writeString(file, text.replace("\"latency_ms\":5", "\"latency_ms\":6"));

        assertThat(verify("--folder", folder.toString())).isEqualTo(1);

        assertThat(out()).hasSize(1);
        assertThat(out().get(0)).startsWith("airlock: the audit log " + file + " is DAMAGED: line 4 (byte ")
                .endsWith(", record 4: prev does not match the hash of the record before it: a record was changed,"
                        + " removed, added or moved");
    }

    @Test
    void theExpectedHeadCatchesALogCutAtTheEndThatOtherwiseLooksIntact() throws Exception {
        session("aaaaaaaaaaaa");
        AuditRecord last = session("bbbbbbbbbbbb");

        assertThat(verify("--folder", folder.toString(), "--expect-head", head(last))).isZero();
        assertThat(out().get(1)).isEqualTo("airlock: head " + head(last) + " (holds the expected head 8)");

        // The second run is cut away, cleanly at a line end: alone, the log still checks out.
        List<String> lines = Files.readAllLines(file);
        Files.writeString(file, String.join("\n", lines.subList(0, 4)) + "\n");
        assertThat(verify("--folder", folder.toString())).isZero();
        assertThat(verify("--folder", folder.toString(), "--expect-head", head(last))).isEqualTo(1);
        assertThat(out().get(0)).endsWith("is DAMAGED: the log ends at record 4, before the expected head 8:"
                + " records were cut from the end");
    }

    @Test
    void anEmptyLogHasNothingToCheckUnlessAHeadWasExpected() throws Exception {
        Files.createDirectories(folder);
        Files.write(file, new byte[0]);

        assertThat(verify("--folder", folder.toString())).isEqualTo(2);
        assertThat(out()).containsExactly("airlock: the audit log " + file + " has no records, so there is nothing"
                + " to check");

        assertThat(verify("--folder", folder.toString(), "--expect-head", "3:" + "5d".repeat(32))).isEqualTo(1);
    }

    @Test
    void aMissingLogCannotBeChecked() {
        assertThat(verify("--folder", folder.toString())).isEqualTo(2);
        assertThat(err()).isEqualTo("airlock: there is no audit log at " + file + System.lineSeparator());
        assertThat(folder).doesNotExist();
    }

    @Test
    void aHalfWrittenLastLineCannotBeCheckedInFull() throws Exception {
        session("aaaaaaaaaaaa");
        Files.write(file, "{\"approval\":".getBytes(StandardCharsets.UTF_8), StandardOpenOption.APPEND);

        assertThat(verify("--folder", folder.toString())).isEqualTo(2);
        assertThat(out().get(0)).contains(" could not be checked in full: the last line, line 5 (byte ")
                .contains("Starting airlock seals that line; then check again. Checked so far: 4 records");
    }

    @Test
    void recordsOfANewerFormatCannotBeCheckedInFull() throws Exception {
        AuditRecord stop = session("aaaaaaaaaaaa");
        Files.writeString(file, "{\"prev\":\"" + stop.hash() + "\",\"seq\":5,\"type\":\"new\",\"version\":2}\n",
                StandardOpenOption.APPEND);

        assertThat(verify("--folder", folder.toString())).isEqualTo(2);
        assertThat(out().get(0)).contains("version 2 is not supported").endsWith("Check it with a newer airlock."
                + " Checked: 5 records, 1 start, 1 stop");
    }

    @Test
    void aMalformedExpectedHeadIsRefused() throws Exception {
        session("aaaaaaaaaaaa");

        assertThat(verify("--folder", folder.toString(), "--expect-head", "12")).isEqualTo(2);
        assertThat(err()).startsWith("airlock: Invalid value for option '--expect-head'");
    }

    @Test
    void theFolderAndTheConfigCannotBothBeGiven() {
        assertThat(verify("--folder", folder.toString(), "--config", "airlock.yaml")).isEqualTo(2);
        assertThat(verify()).isEqualTo(2);
    }

    // ---- runs and calls left open --------------------------------------------------------------------

    @Test
    void manyRunsWithoutAStopAreCountedAndOnlyTheLatestListed() throws Exception {
        // Five runs killed without a stop record, as on Windows when a client ends airlock.
        List<Long> starts = new ArrayList<>();
        for (int i = 1; i <= 5; i++) {
            AuditLog log = AuditLog.open(folder, "%012x".formatted(i), START, notice -> { });
            starts.add(log.startRecord().seq());
            log.append(allow("%012x".formatted(100 + i)));
        }

        assertThat(verify("--folder", folder.toString())).isZero();

        assertThat(out()).containsSequence(
                "airlock: note: 5 airlock runs have no stop record: still running, or killed or crashed (usual when"
                        + " a client ends airlock by killing it); the latest 3:",
                "  airlock 000000000003, started in record " + starts.get(2),
                "  airlock 000000000004, started in record " + starts.get(3),
                "  airlock 000000000005, started in record " + starts.get(4),
                "airlock: note: 5 forwarded calls have no result record; the latest 3:",
                "  decided in record " + (starts.get(2) + 1) + ": ref 000000000067, tool brokerage__quote (airlock"
                        + " 000000000003 may still be running it)",
                "  decided in record " + (starts.get(3) + 1) + ": ref 000000000068, tool brokerage__quote (airlock"
                        + " 000000000004 may still be running it)",
                "  decided in record " + (starts.get(4) + 1) + ": ref 000000000069, tool brokerage__quote (airlock"
                        + " 000000000005 may still be running it)");
        assertThat(out()).hasSize(2 + 4 + 4);
    }

    @Test
    void aFewOpenItemsAreAllListed() throws Exception {
        AuditLog log = AuditLog.open(folder, "aaaaaaaaaaaa", START, notice -> { });
        AuditRecord decision = log.append(allow("000000000001"));
        log.stop();

        assertThat(verify("--folder", folder.toString())).isZero();

        assertThat(out()).endsWith(
                "airlock: note: 1 forwarded call has no result record:",
                "  decided in record " + decision.seq() + ": ref 000000000001, tool brokerage__quote (its airlock"
                        + " stopped without recording a result)");
    }

    // ---- reading only -------------------------------------------------------------------------------

    @Test
    void verifyChangesNothingAndNeedsOnlyReadAccess() throws Exception {
        session("aaaaaaaaaaaa");
        AuditRecord last = session("bbbbbbbbbbbb");
        Map<Path, String> before = snapshot();
        readOnly(true);
        try {
            assertThat(verify("--folder", folder.toString(), "--expect-head", head(last))).as(err()).isZero();
            assertThat(snapshot()).isEqualTo(before);
        } finally {
            readOnly(false);
        }
    }

    @Test
    void aCopiedLogWithoutItsLockFileIsCheckedWithoutCreatingOne() throws Exception {
        session("aaaaaaaaaaaa");
        Files.delete(folder.resolve(AuditLog.LOCK_NAME));
        Map<Path, String> before = snapshot();

        assertThat(verify("--folder", folder.toString())).isZero();
        assertThat(snapshot()).isEqualTo(before);
    }

    /** Every file in the audit folder with its size, time and bytes. */
    private Map<Path, String> snapshot() throws IOException {
        Map<Path, String> files = new LinkedHashMap<>();
        try (Stream<Path> list = Files.list(folder)) {
            for (Path path : list.sorted().toList()) {
                files.put(path.getFileName(), Files.size(path) + " " + Files.getLastModifiedTime(path) + " "
                        + Arrays.hashCode(Files.readAllBytes(path)));
            }
        }
        return files;
    }

    /** Takes away, or gives back, every write permission on the audit folder and its files. */
    private void readOnly(boolean on) throws IOException {
        boolean posix = Files.getFileStore(folder).supportsFileAttributeView("posix");
        List<Path> files;
        try (Stream<Path> list = Files.list(folder)) {
            files = list.toList();
        }
        for (Path path : files) {
            if (posix) {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(on ? "r--r--r--" : "rw-r--r--"));
            } else {
                assertThat(path.toFile().setWritable(!on)).isTrue();
            }
        }
        if (posix) {
            Files.setPosixFilePermissions(folder, PosixFilePermissions.fromString(on ? "r-xr-xr-x" : "rwxr-xr-x"));
        }
        if (on) {
            // Root may write anyway; then this test proves nothing about permissions.
            assumeTrue(!Files.isWritable(file), "the test runs as a user who can write read-only files");
        }
    }
}
