package io.github.yineeng.airlock.core.audit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.audit.AuditWriteException.Kind;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.stream.IntStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The audit log shared by real, separate JVMs ({@link AuditLogChild}): appending at the same time,
 * and a writer killed mid-write or at a random moment.
 */
class AuditLogProcessTest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    private static final Duration WAIT = Duration.ofSeconds(60);

    @TempDir
    Path dir;

    private Path folder;
    private Path file;
    private String argFileRef;
    private final List<Process> started = new ArrayList<>();

    @BeforeEach
    void setUp() throws IOException {
        folder = dir.resolve("audit");
        file = folder.resolve(AuditLog.FILE_NAME);
        Path argFile = dir.resolve("classpath.args");
        Files.writeString(argFile, "-cp \"" + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        argFileRef = "@" + argFile.toString().replace('\\', '/');
    }

    @AfterEach
    void stopChildren() throws InterruptedException {
        for (Process process : started) {
            process.destroyForcibly();
            process.waitFor(10, TimeUnit.SECONDS);
        }
    }

    private Process child(String... args) throws IOException {
        List<String> command = new ArrayList<>(List.of(JAVA, argFileRef, AuditLogChild.class.getName()));
        command.addAll(Arrays.asList(args));
        Process process = new ProcessBuilder(command)
                .redirectError(dir.resolve("child-" + started.size() + ".err").toFile())
                .start();
        started.add(process);
        return process;
    }

    /** Waits for the child to print this line. */
    private void await(Process process, String line) throws Exception {
        BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8));
        String said = CompletableFuture.supplyAsync(() -> {
            try {
                return out.readLine();
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }).get(WAIT.toSeconds(), TimeUnit.SECONDS);
        assertThat(said).as(errors()).isEqualTo(line);
    }

    private void exits(Process process, int code) throws Exception {
        assertThat(process.waitFor(WAIT.toSeconds(), TimeUnit.SECONDS)).as(errors()).isTrue();
        assertThat(process.exitValue()).as(errors()).isEqualTo(code);
    }

    private String errors() {
        StringBuilder all = new StringBuilder();
        for (int i = 0; i < started.size(); i++) {
            try {
                all.append(Files.readString(dir.resolve("child-" + i + ".err")));
            } catch (IOException e) {
                all.append(e);
            }
        }
        return all.toString();
    }

    private long lines() throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        return IntStream.range(0, bytes.length).filter(i -> bytes[i] == '\n').count();
    }

    private void waitForLines(long count) throws Exception {
        long deadline = System.nanoTime() + WAIT.toNanos();
        while (lines() < count) {
            assertThat(System.nanoTime()).as("waiting for %d lines; %s", count, errors()).isLessThan(deadline);
            Thread.sleep(5);
        }
    }

    private AuditLog openHere(String instance, Duration lockTimeout) throws AuditWriteException {
        return AuditLog.open(folder, instance, AuditLogChild.START, notice -> { }, Clock.systemUTC(), lockTimeout,
                AuditLog.DIRECT);
    }

    private static List<String> tools(List<AuditRecord> records, String instance) {
        return records.stream().map(AuditRecord::event).filter(CallDecision.class::isInstance)
                .map(e -> ((CallDecision) e).tool()).filter(tool -> tool.startsWith(instance + "-")).toList();
    }

    private static List<String> numbered(String instance, int count) {
        return IntStream.range(0, count).mapToObj(i -> instance + "-" + i).toList();
    }

    @Test
    void twoProcessesAppendingAtOnceKeepOneIntactChainWithEveryRecord() throws Exception {
        int each = 300;
        Process a = child("append", folder.toString(), "aaaaaaaaaaaa", Integer.toString(each));
        Process b = child("append", folder.toString(), "bbbbbbbbbbbb", Integer.toString(each));
        await(a, "ready");
        await(b, "ready");
        for (Process process : List.of(a, b)) {
            OutputStream in = process.getOutputStream();
            in.write("go\n".getBytes(StandardCharsets.UTF_8));
            in.flush();
        }
        exits(a, 0);
        exits(b, 0);

        List<AuditRecord> records = ChainCheck.intact(file);
        assertThat(records).hasSize(2 + 2 * each + 2);
        // Every record of each process, once, in the order that process wrote them.
        assertThat(tools(records, "aaaaaaaaaaaa")).containsExactlyElementsOf(numbered("aaaaaaaaaaaa", each));
        assertThat(tools(records, "bbbbbbbbbbbb")).containsExactlyElementsOf(numbered("bbbbbbbbbbbb", each));
        // They wrote at the same time and took turns: neither kept the other waiting for long.
        long switches = IntStream.range(1, records.size())
                .filter(i -> !records.get(i).instance().equals(records.get(i - 1).instance())).count();
        assertThat(switches).as("times the writer changed").isGreaterThan(each / 2);
    }

    @Test
    void aWriterKilledMidWriteLeavesItsHalfLineForTheNextOneToSeal() throws Exception {
        Process dying = child("die-mid-write", folder.toString(), "aaaaaaaaaaaa");
        await(dying, "ready");
        exits(dying, 9);
        byte[] left = Files.readAllBytes(file);
        assertThat(left[left.length - 1]).as("ends mid-line").isNotEqualTo((byte) '\n');
        int fragmentStart = new String(left, StandardCharsets.UTF_8).lastIndexOf('\n') + 1;

        // It died holding the lock; the operating system released it, so this does not wait.
        long started = System.nanoTime();
        openHere("cccccccccccc", Duration.ofSeconds(5)).append(AuditLogChild.decision("after"));
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(4));

        List<AuditRecord> records = ChainCheck.intact(file);
        assertThat(records).extracting(r -> r.event().type()).containsExactly("start", "torn", "start", "decision");
        Torn torn = (Torn) records.get(1).event();
        assertThat(torn.offset()).isEqualTo(fragmentStart);
        assertThat(torn.length()).isEqualTo(left.length - fragmentStart);
        // What was left is the first half of the decision it was writing.
        assertThat(new String(left, fragmentStart, left.length - fragmentStart, StandardCharsets.UTF_8))
                .startsWith("{\"approval\":null,\"call_sha256\":\"" + "e3".repeat(8));
    }

    @Test
    void writersKilledAtRandomMomentsNeverBreakTheChain() throws Exception {
        List<String> instances = List.of("111111111111", "222222222222", "333333333333");
        // Different moments within a write, after it has surely got going however busy the machine is.
        long[] delays = {0, 3, 17};
        for (int i = 0; i < instances.size(); i++) {
            Process looping = child("loop", folder.toString(), instances.get(i));
            await(looping, "ready");
            waitForLines(lines() + 20);
            Thread.sleep(delays[i]);
            looping.destroyForcibly();
            assertThat(looping.waitFor(WAIT.toSeconds(), TimeUnit.SECONDS)).isTrue();
        }

        openHere("cccccccccccc", Duration.ofSeconds(5)).append(AuditLogChild.decision("after"));

        List<AuditRecord> records = ChainCheck.intact(file);
        assertThat(records.stream().filter(r -> r.event().type().equals("start"))).hasSize(4);
        for (String instance : instances) {
            // No gaps: each killed writer's records are all there, up to where it was killed.
            List<String> written = tools(records, instance);
            assertThat(written).as(instance).isNotEmpty().containsExactlyElementsOf(numbered(instance, written.size()));
        }
    }

    @Test
    void aLockHeldByAnotherProcessRefusesTheRecordUntilThatProcessDies() throws Exception {
        Files.createDirectories(folder);
        Process holder = child("hold", folder.toString());
        await(holder, "locked");

        assertThatThrownBy(() -> openHere("cccccccccccc", Duration.ofMillis(300)))
                .isInstanceOfSatisfying(AuditWriteException.class, e -> assertThat(e.kind()).isEqualTo(Kind.NOT_WRITTEN))
                .hasMessageContaining("the audit log stayed busy for 300 ms (its lock is ");
        assertThat(file).doesNotExist();

        holder.destroyForcibly();
        assertThat(holder.waitFor(WAIT.toSeconds(), TimeUnit.SECONDS)).isTrue();
        openHere("cccccccccccc", Duration.ofSeconds(5));
        assertThat(ChainCheck.intact(file)).hasSize(1);
    }
}
