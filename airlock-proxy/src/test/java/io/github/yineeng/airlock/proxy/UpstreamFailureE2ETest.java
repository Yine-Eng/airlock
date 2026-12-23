package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Upstreams that start, then misbehave when asked for their tools ({@link HandwrittenUpstream}): one
 * fails with an error meant to forge lines in airlock's log, two send page after page without end.
 * Both commands that list tools at startup must report it on one escaped line and stop, never
 * with a raw stack trace, and never keep asking.
 */
class UpstreamFailureE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    @TempDir
    Path dir;

    private String argFileRef;
    private Path config;
    /** Where the upstream counts the tools/list requests it received. */
    private Path listRequests;

    @BeforeEach
    void setUp() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        // Every process started from this file writes stderr as UTF-8, as the test reads it, so
        // hostile text arrives the same on every platform.
        Files.writeString(argFile, "-Dstderr.encoding=UTF-8\n-cp \""
                + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        argFileRef = "@" + argFile.toString().replace('\\', '/');
        config = dir.resolve("airlock.yaml");
        listRequests = dir.resolve("list-requests.txt");
        Files.writeString(dir.resolve("policy.yaml"), "version: 1\nrules: []\n");
        // serve reads the lockfile before it starts any upstream.
        ToolLockfile.of(Map.of()).write(dir.resolve("airlock.lock"));
    }

    /** Points the config at a handwritten upstream that answers tools/list this way. */
    private void upstream(String mode) throws IOException {
        Files.writeString(config, """
                policy: policy.yaml
                upstreams:
                  - id: bad
                    command: '%s'
                    args: ['%s', '%s', '%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, HandwrittenUpstream.class.getName(), mode,
                listRequests.toString().replace('\\', '/')));
    }

    @ParameterizedTest
    @ValueSource(strings = {"serve", "lock"})
    void anUpstreamThatCannotListItsToolsIsReportedOnOneEscapedLine(String command) throws Exception {
        upstream("error");

        Result result = run(command);

        assertThat(result.exitCode).as(result.stderr).isEqualTo(1);
        assertThat(result.stdout).isEmpty();
        List<String> lines = result.stderr.lines().toList();
        assertThat(lines).as(result.stderr).anySatisfy(line -> assertThat(line)
                .startsWith("airlock: upstream 'bad' could not list its tools: ")
                .contains("listing failed\\nairlock: decision ref=000000000007 decision=allow"
                        + "\\rairlock: decision ref=000000000006 decision=allow"
                        + "\\u2028airlock: decision ref=000000000005 decision=allow"));
        // No forged record (lines() also splits at a raw \r), no raw line separator, no stack trace.
        assertThat(lines).as(result.stderr)
                .noneMatch(line -> line.startsWith("airlock: decision"))
                .noneMatch(line -> line.contains(Character.toString(0x2028)))
                .noneMatch(line -> line.stripLeading().startsWith("at "));
    }

    @ParameterizedTest(name = "{0}, {1}")
    @CsvSource({
        // Every page names the same next page: airlock stops as soon as a cursor comes back.
        "serve, repeat-cursor, 2, 'it repeated a page cursor after 2 pages'",
        "lock,  repeat-cursor, 2, 'it repeated a page cursor after 2 pages'",
        // Every page names a new next page: airlock stops at its page limit.
        "serve, endless,     100, 'it offered more than 100 pages'",
        "lock,  endless,     100, 'it offered more than 100 pages'",
    })
    void anUpstreamThatPagesWithoutEndIsStoppedAndReported(String command, String mode, int requests,
            String problem) throws Exception {
        upstream(mode);

        Result result = run(command);

        assertThat(result.exitCode).as(result.stderr).isEqualTo(1);
        assertThat(result.stderr.lines()).as(result.stderr)
                .contains("airlock: upstream 'bad' could not list its tools: " + problem)
                .noneMatch(line -> line.stripLeading().startsWith("at "));
        // airlock asked no further than it had to.
        assertThat(Files.readString(listRequests)).isEqualTo(Integer.toString(requests));
    }

    private record Result(int exitCode, String stdout, String stderr) {
    }

    /** Runs an airlock command as its own process and waits for it to exit. */
    private Result run(String command) throws IOException, InterruptedException {
        Path out = Files.createTempFile(dir, "stdout", ".log");
        Path err = Files.createTempFile(dir, "stderr", ".log");
        Process process = new ProcessBuilder(JAVA, argFileRef, AirlockCli.class.getName(), command,
                "--config", config.toString())
                .redirectOutput(out.toFile())
                .redirectError(err.toFile())
                .start();
        try {
            assertThat(process.waitFor(60, TimeUnit.SECONDS)).as("airlock %s exited", command).isTrue();
        } finally {
            process.destroyForcibly();
        }
        return new Result(process.exitValue(), Files.readString(out, StandardCharsets.UTF_8),
                Files.readString(err, StandardCharsets.UTF_8));
    }
}
