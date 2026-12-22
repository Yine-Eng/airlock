package io.github.yineeng.airlock.proxy.log;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.ServiceLoader;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.spi.SLF4JServiceProvider;

/** airlock's SLF4J backend, used through SLF4J the way the libraries use it. */
class AirlockLoggerTest {

    private static final String FORGED = "\nairlock: decision ref=000000000009 decision=allow";

    private final PrintStream realErr = System.err;
    private final PrintStream realOut = System.out;
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    @BeforeEach
    void captureStreams() {
        System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
        System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
    }

    @AfterEach
    void restoreStreams() {
        System.setErr(realErr);
        System.setOut(realOut);
    }

    @Test
    void airlocksBackendIsTheOnlyProviderAndTheActiveOne() {
        List<SLF4JServiceProvider> providers = new ArrayList<>();
        ServiceLoader.load(SLF4JServiceProvider.class).forEach(providers::add);

        assertThat(providers).singleElement().isInstanceOf(AirlockLogProvider.class);
        assertThat(LoggerFactory.getILoggerFactory()).isInstanceOf(AirlockLoggerFactory.class);
    }

    @Test
    void writesWarningsAndErrorsToStderrInTheUsualFormatAndNothingElse() {
        Logger log = LoggerFactory.getLogger("io.example.Thing");

        log.trace("t");
        log.debug("d");
        log.info("i {}", 1);
        log.warn("tool {} has {} problems", "echo", 2);
        log.error("gave up");

        String thread = Thread.currentThread().getName();
        assertThat(lines()).containsExactly(
                "[" + thread + "] WARN io.example.Thing - tool echo has 2 problems",
                "[" + thread + "] ERROR io.example.Thing - gave up");
        assertThat(log.isInfoEnabled()).isFalse();
        assertThat(log.isWarnEnabled()).isTrue();
        assertThat(out.size()).as("stdout carries the MCP protocol").isZero();
    }

    @Test
    void anArgumentCannotStartALineOrRedrawOne() {
        LoggerFactory.getLogger("io.example.Thing").warn("Tool name contains invalid characters: '{}'",
                "bad" + FORGED + "\u2028\u001b[2K\u202e");

        assertThat(lines()).singleElement().asString().endsWith("invalid characters: 'bad\\nairlock: decision"
                + " ref=000000000009 decision=allow\\u2028\\u001b[2K\\u202e'");
    }

    @Test
    void theLoggerAndThreadNamesAreEscapedToo() throws Exception {
        Thread thread = new Thread(() -> LoggerFactory.getLogger("odd" + FORGED).warn("x"), "worker" + FORGED);
        thread.start();
        thread.join();

        assertThat(lines()).containsExactly("[worker\\nairlock: decision ref=000000000009 decision=allow] WARN"
                + " odd\\nairlock: decision ref=000000000009 decision=allow - x");
    }

    @Test
    void anExceptionWithItsCauseAndSuppressedOnesFollowsOnIndentedLines() {
        IllegalStateException failure = new IllegalStateException("upstream said" + FORGED,
                new RuntimeException("cause\u2028airlock: forged"));
        failure.addSuppressed(new IllegalArgumentException("suppressed\rairlock: forged"));

        LoggerFactory.getLogger("io.example.Thing").warn("call failed", failure);

        List<String> lines = lines();
        assertThat(lines.get(0)).endsWith(" WARN io.example.Thing - call failed");
        assertThat(lines.subList(1, lines.size())).allSatisfy(line -> assertThat(line).startsWith("    "));
        assertThat(lines).noneMatch(line -> line.startsWith("airlock:"))
                .contains("    java.lang.IllegalStateException: upstream said\\nairlock: decision ref=000000000009"
                                + " decision=allow",
                        "        Suppressed: java.lang.IllegalArgumentException: suppressed\\rairlock: forged",
                        "    Caused by: java.lang.RuntimeException: cause\\u2028airlock: forged");
        assertThat(lines).anyMatch(line -> line.startsWith("        at io.github.yineeng.airlock.proxy.log."));
        assertThat(lines).anyMatch(line -> line.startsWith("            at "));  // the suppressed one's frames
    }

    @Test
    void anExceptionThatRefersBackToItselfIsShownOnce() {
        RuntimeException a = new RuntimeException("a");
        RuntimeException b = new RuntimeException("b", a);
        a.initCause(b);
        a.addSuppressed(b);

        LoggerFactory.getLogger("io.example.Thing").error("loop", a);

        assertThat(lines()).filteredOn(line -> line.contains("[shown above: ")).hasSize(2);
    }

    @Test
    void aRecordThatCannotBeBuiltIsReplacedByANoteAndTheCallerCarriesOn() {
        Object hostile = new Object() {
            @Override
            public String toString() {
                throw new IllegalStateException("no");
            }
        };

        assertThatCode(() -> LoggerFactory.getLogger("io.example.Thing").warn("value {}", hostile))
                .doesNotThrowAnyException();
        assertThat(lines()).singleElement().asString()
                .endsWith(" WARN io.example.Thing - (this record could not be written: java.lang.IllegalStateException)");
    }

    @Test
    void fillsInPlaceholdersAsSlf4jDoes() {
        assertThat(AirlockLogger.format("a {} b {}", new Object[] {1, "two"})).isEqualTo("a 1 b two");
        assertThat(AirlockLogger.format("a {} b {}", new Object[] {1})).isEqualTo("a 1 b {}");
        assertThat(AirlockLogger.format("a {}", new Object[] {1, 2})).isEqualTo("a 1");
        assertThat(AirlockLogger.format("literal \\{} then {}", new Object[] {"x"})).isEqualTo("literal {} then x");
        assertThat(AirlockLogger.format("list {}", new Object[] {new Object[] {"a", null}})).isEqualTo("list [a, null]");
        assertThat(AirlockLogger.format("none {}", null)).isEqualTo("none {}");
        assertThat(AirlockLogger.format(null, null)).isEqualTo("null");
    }

    @Test
    void aFailingStderrDoesNotBreakTheCaller() {
        System.setErr(new PrintStream(new OutputStream() {
            @Override
            public void write(int b) {
                throw new IllegalStateException("broken stderr");
            }
        }) {
            @Override
            public void println(String x) {
                throw new IllegalStateException("broken stderr");
            }
        });

        assertThatCode(() -> LoggerFactory.getLogger("io.example.Thing").warn("x")).doesNotThrowAnyException();
    }

    @Test
    void recordsFromManyThreadsNeverMix() throws Exception {
        Logger log = LoggerFactory.getLogger("io.example.Thing");
        int threads = 8;
        int records = 200;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                int thread = t;
                done.add(pool.submit(() -> {
                    for (int r = 0; r < records; r++) {
                        String id = thread + "-" + r;
                        log.warn("record {}", id, new RuntimeException("for " + id, new RuntimeException("cause " + id)));
                    }
                }));
            }
            for (Future<?> f : done) {
                f.get();
            }
        } finally {
            pool.shutdown();
        }

        // Each record's lines come together: its exception and cause name the record's own id.
        String current = null;
        int recordsSeen = 0;
        for (String line : lines()) {
            if (line.startsWith("[")) {
                current = line.substring(line.indexOf("record ") + "record ".length());
                recordsSeen++;
            } else if (!line.startsWith("        at ")) {
                assertThat(line).as("a line of record %s", current).endsWith(" " + current);
            }
        }
        assertThat(recordsSeen).isEqualTo(threads * records);
    }

    private List<String> lines() {
        return err.toString(StandardCharsets.UTF_8).lines().toList();
    }
}
