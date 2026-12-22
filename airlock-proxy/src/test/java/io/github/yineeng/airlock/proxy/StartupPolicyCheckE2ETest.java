package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.mock.brokerage.MockBrokerageServer;
import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code airlock serve} refuses to start, with exit code 2 and every problem listed, when there is
 * no usable policy or the policy does not fit the approved upstream tools. It never serves in that state.
 */
class StartupPolicyCheckE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    @TempDir
    Path dir;

    private String argFileRef;

    @BeforeEach
    void writeClasspath() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        Files.writeString(argFile, "-cp \"" + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        argFileRef = "@" + argFile.toString().replace('\\', '/');
    }

    @Test
    void policyThatDoesNotFitTheUpstreamToolsStopsStartupAndListsEveryProblem() throws Exception {
        writePolicy("""
                version: 1
                rules:
                  - id: typo-tool
                    tool: brokerage__trasfer
                    decision: allow
                  - id: typo-field
                    tool: brokerage__transfer
                    decision: allow
                    when:
                      ammount: { lte: 1000 }
                """);

        Files.copy(Path.of("..", "examples", "airlock.lock"), dir.resolve("airlock.lock"));

        Result result = serve(config("policy: policy.yaml\n"));

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr)
                .contains("rules[0] 'typo-tool': tool 'brokerage__trasfer' is not in airlock.lock")
                .contains("rules[1] 'typo-field': when.ammount: brokerage__transfer has no field 'ammount' (fields: "
                        + "amount, currency, dry_run, from_account, memo, to_account)")
                .doesNotContain("serving");
        assertThat(result.stdout).isEmpty();
    }

    @Test
    void invalidPolicyFileStopsStartupBeforeAnyUpstreamIsLaunched() throws Exception {
        writePolicy("""
                version: 1
                rules:
                  - id: quoted-number
                    tool: brokerage__transfer
                    decision: allow
                    when:
                      amount: { lte: "1000" }
                """);
        // If an upstream were launched, this command would fail with a different message.
        Path config = Files.writeString(dir.resolve("airlock.yaml"), """
                policy: policy.yaml
                upstreams:
                  - id: brokerage
                    command: does-not-exist-airlock-test
                """);

        Result result = serve(config);

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr).contains("rules[0] 'quoted-number': when.amount.lte: must be a number")
                .doesNotContain("does-not-exist-airlock-test");
    }

    @Test
    void missingPolicyFileStopsStartup() throws Exception {
        Result result = serve(config("policy: no-such-policy.yaml\n"));

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr).contains("policy file not found: ")
                .contains(dir.resolve("no-such-policy.yaml").toString());
    }

    @Test
    void configWithoutAPolicyStopsStartup() throws Exception {
        Result result = serve(config(""));

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: invalid config: policy is required");
    }

    // -- helpers --

    private void writePolicy(String yaml) throws IOException {
        Files.writeString(dir.resolve("policy.yaml"), yaml);
    }

    private Path config(String policyLine) throws IOException {
        return Files.writeString(dir.resolve("airlock.yaml"), policyLine + """
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, MockBrokerageServer.class.getName()));
    }

    private record Result(int exitCode, String stdout, String stderr) {
    }

    private Result serve(Path config) throws IOException, InterruptedException {
        Path out = dir.resolve("stdout.log");
        Path err = dir.resolve("stderr.log");
        Process process = new ProcessBuilder(JAVA, argFileRef, AirlockCli.class.getName(), "serve",
                "--config", config.toString())
                .redirectOutput(out.toFile())
                .redirectError(err.toFile())
                .start();
        // stdin stays open: a proxy that wrongly started serving would wait for input and time out.
        try {
            assertThat(process.waitFor(60, TimeUnit.SECONDS)).as("airlock exited").isTrue();
        } finally {
            process.destroyForcibly();
        }
        return new Result(process.exitValue(), Files.readString(out, StandardCharsets.UTF_8),
                Files.readString(err, StandardCharsets.UTF_8));
    }
}
