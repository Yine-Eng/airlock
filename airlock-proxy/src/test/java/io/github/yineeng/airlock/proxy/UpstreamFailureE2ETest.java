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
import org.junit.jupiter.params.provider.ValueSource;

/**
 * An upstream that starts, then fails to list its tools with an error meant to forge lines in
 * airlock's log ({@link ListFailsServer}). Both commands that list tools at startup must report it
 * on one escaped line and stop, never with a raw stack trace.
 */
class UpstreamFailureE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    @TempDir
    Path dir;

    private String argFileRef;
    private Path config;

    @BeforeEach
    void setUp() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        // Every process started from this file writes stderr as UTF-8, as the test reads it, so
        // hostile text arrives the same on every platform.
        Files.writeString(argFile, "-Dstderr.encoding=UTF-8\n-cp \""
                + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        argFileRef = "@" + argFile.toString().replace('\\', '/');
        config = dir.resolve("airlock.yaml");
        Files.writeString(dir.resolve("policy.yaml"), "version: 1\nrules: []\n");
        // serve reads the lockfile before it starts any upstream.
        ToolLockfile.of(Map.of()).write(dir.resolve("airlock.lock"));
        Files.writeString(config, """
                policy: policy.yaml
                upstreams:
                  - id: bad
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, ListFailsServer.class.getName()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"serve", "lock"})
    void anUpstreamThatCannotListItsToolsIsReportedOnOneEscapedLine(String command) throws Exception {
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
