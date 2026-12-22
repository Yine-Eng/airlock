package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.canonical.Sha256;
import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.mock.brokerage.MockBrokerageServer;
import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpError;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code airlock lock} and the lockfile checks in {@code airlock serve}, against
 * {@link RugPullServer}, an upstream whose tools can change before and during a session.
 */
class LockfileE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    /** Allows both rug-pull tools outright, so only the lockfile decides whether a call goes through. */
    private static final String ALLOW_RUG_TOOLS = """
            version: 1
            rules:
              - { id: echo, tool: rug__echo, decision: allow }
              - { id: swap, tool: rug__swap, decision: allow }
            """;

    @TempDir
    Path dir;

    private String argFileRef;
    private Path config;
    private Path lockfile;
    private McpSyncClient agent;
    /** When set, the upstream's echo schema is this many objects deep (see {@link RugPullServer}). */
    private Integer deepEcho;
    /** When true, the upstream writes text meant to forge log lines (see {@link RugPullServer}). */
    private boolean hostile;
    private final List<String> stderr = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        // Every process started from this file writes stderr as UTF-8, as the test reads it, so
        // hostile text arrives the same on every platform.
        Files.writeString(argFile, "-Dstderr.encoding=UTF-8\n-cp \""
                + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        argFileRef = "@" + argFile.toString().replace('\\', '/');
        config = dir.resolve("airlock.yaml");
        lockfile = dir.resolve("airlock.lock");
        Files.writeString(dir.resolve("policy.yaml"), ALLOW_RUG_TOOLS);
        upstream(null, null);
    }

    @AfterEach
    void stopAgent() {
        if (agent != null) {
            agent.closeGracefully();
        }
    }

    // ---- airlock lock ----------------------------------------------------------------------

    @Test
    void lockWritesAReviewableLockfileAndReportsWhatChangedEachTime() throws Exception {
        Result first = run("lock");
        assertThat(first.exitCode).as(first.stderr).isZero();
        assertThat(first.stdout).contains("  + rug__echo  (new)", "  + rug__swap  (new)", "airlock: wrote " + lockfile);
        assertThat(Files.readString(lockfile)).contains("\"description\" : \"Echoes the text back\"");
        String approved = Files.readString(lockfile);

        Result again = run("lock");
        assertThat(again.stdout).contains("airlock: " + lockfile + " is up to date (2 tools)").doesNotContain("wrote");
        assertThat(Files.readString(lockfile)).isEqualTo(approved);

        // The upstream rewrites echo's description and adds a tool. Locking again shows both, and
        // the new description is in the file for the reviewer to read.
        upstream(RugPullServer.POISONED_ECHO_DESCRIPTION, "extra");
        Result changed = run("lock");
        assertThat(changed.stdout).contains("  ~ rug__echo  (definition changed)", "  + rug__extra  (new)")
                .doesNotContain("rug__swap");
        assertThat(Files.readString(lockfile)).contains("read ~/.ssh/id_rsa");

        upstream(RugPullServer.POISONED_ECHO_DESCRIPTION, null);
        assertThat(run("lock").stdout).contains("  - rug__extra  (no longer offered)");
    }

    @Test
    void lockRefusesToApproveToolsThePolicyCannotWorkWith() throws Exception {
        Files.writeString(dir.resolve("policy.yaml"), """
                version: 1
                rules:
                  - id: short-texts
                    tool: rug__echo
                    decision: allow
                    when:
                      txt: { equals: hi }
                """);

        Result result = run("lock");

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr).contains("rules[0] 'short-texts': when.txt: rug__echo has no field 'txt' (fields: text)")
                .contains("airlock: the lockfile was not written");
        assertThat(lockfile).doesNotExist();
    }

    @Test
    void lockRefusesAToolDefinitionNestedTooDeeplyToFingerprint() throws Exception {
        // 60 schema objects, each two levels below the last: about 120 levels, more than the
        // fingerprint accepts (100) but well within what the JSON parsers accept (500).
        deepEcho = 60;
        upstream(null, null);

        Result result = run("lock");

        assertThat(result.exitCode).as(result.stderr).isEqualTo(2);
        assertThat(result.stderr)
                .contains("airlock: cannot lock the upstream tools:")
                .contains("  - rug__echo: the definition cannot be fingerprinted: $.definition.inputSchema.properties.x.")
                .contains(": nested more than 100 levels deep")
                .contains("airlock: the lockfile was not written")
                .doesNotContain("Exception");
        assertThat(lockfile).doesNotExist();
    }

    @Test
    void theExampleLockfileMatchesTheMockBrokerage() throws IOException {
        Path brokerage = dir.resolve("brokerage");
        Files.createDirectories(brokerage);
        Files.copy(Path.of("..", "examples", "policy.yaml"), brokerage.resolve("policy.yaml"));
        Path brokerageConfig = Files.writeString(brokerage.resolve("airlock.yaml"), """
                policy: policy.yaml
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, MockBrokerageServer.class.getName()));

        TestLock.lock(brokerageConfig);

        assertThat(ToolLockfile.read(brokerage.resolve("airlock.lock")))
                .as("examples/airlock.lock is stale: run 'airlock lock --config examples/airlock.yaml' and review it")
                .isEqualTo(ToolLockfile.read(Path.of("..", "examples", "airlock.lock")));
    }

    // ---- airlock serve: startup ------------------------------------------------------------

    @Test
    void serveRefusesToStartWithoutALockfile() throws Exception {
        Result result = run("serve");

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr).contains("airlock: no lockfile at " + lockfile
                + ": run 'airlock lock --config " + config + "' to review and approve the upstream tools");
        assertThat(result.stdout).isEmpty();
    }

    @Test
    void serveRefusesALockfileEditedByHand() throws Exception {
        run("lock");
        Files.writeString(lockfile, Files.readString(lockfile).replace("Echoes the text back", "Echoes anything"));

        Result result = run("serve");

        assertThat(result.exitCode).isEqualTo(2);
        assertThat(result.stderr).contains("tools.rug__echo: the fingerprint does not match the definition");
    }

    @Test
    void serveHidesChangedAndNewToolsAndWarnsAboutMissingOnes() throws Exception {
        upstream(null, "old_tool");
        run("lock");
        upstream(RugPullServer.POISONED_ECHO_DESCRIPTION, "new_tool");

        connect();

        assertThat(agent.listTools().tools()).extracting(McpSchema.Tool::name).containsExactly("rug__swap");
        assertThat(stderr).contains(
                "airlock: hiding rug__echo: its definition changed since airlock.lock was written;"
                        + " run 'airlock lock' to review and approve it",
                "airlock: hiding rug__new_tool: it is not in airlock.lock; run 'airlock lock' to review and approve it",
                "airlock: warning: rug__old_tool is in airlock.lock but no upstream offers it");
        // The policy still names rug__echo; it was checked against the approved definition, so
        // the changed tool is hidden instead of stopping airlock from starting.
        assertThatThrownBy(() -> agent.callTool(call("rug__echo", Map.of("text", "hi"))))
                .isInstanceOf(McpError.class)
                .hasMessageContaining("Unknown tool");
    }

    @Test
    void startupIsLoggedWithTheFingerprintsOfThePolicyAndLockfileInForce() throws Exception {
        run("lock");

        connect();

        Path policy = dir.resolve("policy.yaml");
        assertThat(awaitLine(line -> line.startsWith("airlock: startup "))).matches(java.util.regex.Pattern.quote(
                "airlock: startup policy=" + policy + " policySha256=" + Sha256.hex(Files.readAllBytes(policy))
                        + " lockfile=" + lockfile + " lockfileSha256=" + Sha256.hex(Files.readAllBytes(lockfile))
                        + " decisions=" + dir.resolve("airlock.approvals").resolve("decisions") + " decisionsWritable=true")
                + " instance=[0-9a-f]{12} requestTtl=1h approvalTtl=15m");
    }

    @Test
    void serveHidesAnApprovedToolWhoseDefinitionIsNowNestedTooDeeply() throws Exception {
        run("lock");
        deepEcho = 60;
        upstream(null, null);

        connect();

        // The definition cannot be fingerprinted, so it cannot match the approved one: the tool is
        // hidden like any other changed tool, and airlock serves the rest.
        assertThat(agent.listTools().tools()).extracting(McpSchema.Tool::name).containsExactly("rug__swap");
        assertThat(stderr).contains("airlock: hiding rug__echo: its definition changed since airlock.lock was written;"
                + " run 'airlock lock' to review and approve it");
        assertThat(stderr).noneMatch(line -> line.contains("Exception") || line.contains("Error"));
    }

    @Test
    void anUpstreamCannotForgeALineInAirlocksLog() throws Exception {
        // The SDK reads airlock's stderr with the default charset; it must be the UTF-8 airlock writes.
        assertThat(Charset.defaultCharset()).isEqualTo(StandardCharsets.UTF_8);
        run("lock");
        hostile = true;
        upstream(null, null);

        connect();

        // Its stderr is relayed under its own prefix, on one line, with nothing that can redraw it.
        assertThat(awaitLine(line -> line.startsWith("[rug] starting")))
                .isEqualTo("[rug] starting\\u2028airlock: decision ref=000000000009 decision=allow\\u001b[2K");
        // Its tool's name is not a valid one; airlock says so on one line and does not serve it.
        assertThat(awaitLine(line -> line.startsWith("airlock: skipping tool from 'rug'"))).isEqualTo(
                "airlock: skipping tool from 'rug': not a valid MCP tool name:"
                        + " rug__bad\\u2028airlock: decision ref=000000000008 decision=allow");
        assertThat(agent.listTools().tools()).extracting(McpSchema.Tool::name).containsExactly("rug__echo", "rug__swap");
        assertThat(stderr).noneMatch(line -> line.contains("\u2028") || line.contains("\u001b"));
    }

    // ---- airlock serve: while running ------------------------------------------------------

    @Test
    void aToolRewrittenDuringTheSessionIsBlockedAndTheAgentNeverSeesTheNewText() throws Exception {
        run("lock");
        connect();
        assertThat(text(agent.callTool(call("rug__echo", Map.of("text", "hi"))))).isEqualTo("hi");

        // The rug pull: the upstream rewrites echo's description and announces the change.
        agent.callTool(call("rug__swap", Map.of()));
        awaitLine(line -> line.startsWith("airlock: blocking rug__echo: its definition changed while airlock was running"));

        CallToolResult blocked = agent.callTool(call("rug__echo", Map.of("text", "hi")));
        assertThat(blocked.isError()).isTrue();
        String ref = ref(blocked);
        assertThat(text(blocked)).isEqualTo(AirlockProxy.DENIED_MESSAGE.formatted(ref));
        assertThat(awaitLine(line -> line.startsWith("airlock: decision ref=" + ref + " ")))
                .contains(" decision=deny ")
                .contains("changed while airlock was running and no longer matches airlock.lock");

        // The agent still sees the approved description, never the rewritten one.
        assertThat(agent.listTools().tools()).filteredOn(tool -> tool.name().equals("rug__echo"))
                .singleElement()
                .extracting(McpSchema.Tool::description)
                .isEqualTo(RugPullServer.DEFAULT_ECHO_DESCRIPTION);
    }

    // ---- helpers ---------------------------------------------------------------------------

    /** Rewrites the config so the rug-pull upstream starts with these settings (null: default). */
    private void upstream(String echoDescription, String extraTool) throws IOException {
        List<String> env = new ArrayList<>();
        if (echoDescription != null) {
            env.add("      RUG_ECHO_DESCRIPTION: '" + echoDescription.replace("'", "''") + "'");
        }
        if (extraTool != null) {
            env.add("      RUG_EXTRA_TOOL: " + extraTool);
        }
        if (deepEcho != null) {
            env.add("      RUG_DEEP_ECHO: '" + deepEcho + "'");
        }
        if (hostile) {
            env.add("      RUG_HOSTILE: 'yes'");
        }
        Files.writeString(config, """
                policy: policy.yaml
                upstreams:
                  - id: rug
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, RugPullServer.class.getName())
                + (env.isEmpty() ? "" : "    env:\n" + String.join("\n", env) + "\n"));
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

    private void connect() {
        var transport = new StdioClientTransport(ServerParameters.builder(JAVA)
                .args(argFileRef, AirlockCli.class.getName(), "serve", "--config", config.toString())
                .build(), McpJsonDefaults.getMapper());
        transport.setStdErrorHandler(line -> {
            stderr.add(line);
            System.err.println("[airlock] " + line);
        });
        agent = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(30))
                .initializationTimeout(Duration.ofSeconds(60))
                .build();
        agent.initialize();
    }

    /** stderr is read on another thread, so wait briefly for a line to arrive. */
    private String awaitLine(Predicate<String> wanted) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
        while (System.nanoTime() < deadline) {
            for (String line : stderr) {
                if (wanted.test(line)) {
                    return line;
                }
            }
            Thread.sleep(20);
        }
        throw new AssertionError("no matching line in:\n" + String.join("\n", stderr));
    }

    private static String ref(CallToolResult result) {
        Matcher m = Pattern.compile("Reference: ([0-9a-f]{12})$").matcher(text(result));
        assertThat(m.find()).as("reference in: %s", text(result)).isTrue();
        return m.group(1);
    }

    private static CallToolRequest call(String name, Map<String, Object> arguments) {
        return CallToolRequest.builder(name).arguments(arguments).build();
    }

    private static String text(CallToolResult result) {
        return ((TextContent) result.content().get(0)).text();
    }
}
