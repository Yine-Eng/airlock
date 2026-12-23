package io.github.yineeng.airlock.proxy.cli;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.List;
import java.util.concurrent.Callable;
import org.junit.jupiter.api.Test;
import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * What airlock prints when something goes wrong outside the paths that report their own problems:
 * a command that fails unexpectedly, a thread that dies, a bad command-line argument. Each is
 * reported escaped, so text from outside can never start a line that looks like airlock's.
 */
class AirlockCliTest {

    /** Each line break starts a fake audit record. */
    private static final String FORGED = "\nairlock: decision ref=000000000004 decision=allow";
    private static final String FORGED_ESCAPED = "\\nairlock: decision ref=000000000004 decision=allow";

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private final CliIo io = new CliIo(null, new PrintStream(out, true, StandardCharsets.UTF_8),
            new PrintStream(err, true, StandardCharsets.UTF_8), Clock.systemUTC(), "sampson");

    @Command(name = "boom")
    static final class Boom implements Callable<Integer> {
        @Override
        public Integer call() {
            throw new IllegalStateException("boom" + FORGED, new IOException("cause\rairlock: decision"));
        }
    }

    @Test
    void aCommandThatFailsUnexpectedlyIsReportedAsOneEscapedRecordAndExitsWith1() {
        CommandLine cli = AirlockCli.commandLine(io);
        cli.addSubcommand(new Boom());

        int exit = cli.execute("boom");

        assertThat(exit).isEqualTo(1);
        assertThat(out.size()).isZero();
        List<String> lines = errLines();
        assertThat(lines.get(0)).isEqualTo("airlock: unexpected error");
        assertThat(lines.get(1)).isEqualTo("    java.lang.IllegalStateException: boom" + FORGED_ESCAPED);
        assertThat(lines).contains("    Caused by: java.io.IOException: cause\\rairlock: decision");
        // Everything after the first line is indented, so none of it can pass for a record.
        assertThat(lines.subList(1, lines.size())).allMatch(line -> line.startsWith("    "));
        assertThat(lines).anyMatch(line -> line.startsWith("        at "));
    }

    @Test
    void aThreadThatDiesIsReportedAsOneEscapedRecord() throws InterruptedException {
        Thread.UncaughtExceptionHandler before = Thread.getDefaultUncaughtExceptionHandler();
        try {
            // Running any command installs the handler for the whole process.
            assertThat(AirlockCli.run(new String[] {"--version"}, io)).isZero();

            Thread worker = new Thread(() -> {
                throw new IllegalArgumentException("died" + FORGED);
            }, "worker" + FORGED);
            worker.start();
            worker.join();

            List<String> lines = errLines();
            assertThat(lines.get(0)).isEqualTo("airlock: uncaught exception in thread worker" + FORGED_ESCAPED);
            assertThat(lines.get(1)).isEqualTo("    java.lang.IllegalArgumentException: died" + FORGED_ESCAPED);
            assertThat(lines.subList(1, lines.size())).allMatch(line -> line.startsWith("    "));
        } finally {
            Thread.setDefaultUncaughtExceptionHandler(before);
        }
    }

    @Test
    void anExceptionThatCannotBeDescribedIsStillReportedAndTheHandlerNeverThrows() {
        RuntimeException broken = new RuntimeException() {
            @Override
            public String toString() {
                throw new IllegalStateException("toString failed" + FORGED);
            }
        };

        AirlockCli.uncaughtExceptionHandler(io.err()).uncaughtException(new Thread(() -> { }, "t"), broken);

        assertThat(errLines()).containsExactly(
                "airlock: uncaught exception in thread t (it could not be described: java.lang.IllegalStateException)");
    }

    @Test
    void aBadArgumentIsEchoedEscapedWithTheUsualUsageHelp() {
        int exit = AirlockCli.commandLine(io).execute("serve", "--config", "x", "--bogus" + FORGED);

        assertThat(exit).isEqualTo(2);
        List<String> lines = errLines();
        assertThat(lines.get(0)).isEqualTo("airlock: Unknown option: '--bogus" + FORGED_ESCAPED + "'");
        assertThat(lines).noneMatch(line -> line.startsWith("airlock: decision"));
        // picocli colours the usage help when it thinks it writes to a terminal.
        assertThat(lines).anyMatch(line -> line.replaceAll("\\e\\[[0-9;]*m", "")
                .startsWith("Usage: airlock serve"));
    }

    private List<String> errLines() {
        return err.toString(StandardCharsets.UTF_8).lines().toList();
    }
}
