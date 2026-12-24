package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditLog;
import io.github.yineeng.airlock.core.audit.AuditRecord;
import io.github.yineeng.airlock.core.audit.AuditReport;
import io.github.yineeng.airlock.core.audit.AuditVerifier;
import io.github.yineeng.airlock.mock.brokerage.MockBrokerageServer;
import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpError;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The audit log written by the real airlock process, in front of a real upstream process, driven by
 * the SDK client like an agent would. Each test starts its own airlock with its own audit folder.
 */
class AuditE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    private static final Pattern REF = Pattern.compile("Reference: ([0-9a-f]{12})");

    @TempDir
    Path dir;

    private String argFileRef;
    private Path config;
    private Path folder;
    private Path logFile;
    private final List<McpSyncClient> agents = new ArrayList<>();
    private final List<String> stderr = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        Files.writeString(argFile, "-Dstderr.encoding=UTF-8\n-cp \""
                + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        argFileRef = "@" + argFile.toString().replace('\\', '/');
        config = dir.resolve("airlock.yaml");
        folder = dir.resolve("airlock.audit");
        logFile = folder.resolve(AuditLog.FILE_NAME);
    }

    @AfterEach
    void stopAgents() {
        agents.forEach(McpSyncClient::closeGracefully);
    }

    @Test
    void aCallWhoseDecisionCannotBeWrittenNeverReachesTheUpstream() throws Exception {
        McpSyncClient agent = serveBrokerage();
        assertThat(cash(agent, "ACC-1002")).isEqualTo("5000.00");

        // Another process holds the audit log's lock for longer than airlock waits for it.
        CallToolResult refused;
        try (FileChannel channel = FileChannel.open(folder.resolve(AuditLog.LOCK_NAME), StandardOpenOption.WRITE);
                FileLock held = channel.lock()) {
            refused = agent.callTool(transfer("ACC-1002", "ACC-2001", 250));
        }

        assertThat(refused.isError()).isTrue();
        String ref = ref(refused);
        assertThat(text(refused)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted(ref));
        assertThat(awaitLine(line -> line.startsWith("airlock: refused the call " + ref + " ")))
                .contains("the audit log stayed busy for 5000 ms");
        // The lock is free again: the money never moved, and the same transfer now goes through.
        assertThat(cash(agent, "ACC-1002")).isEqualTo("5000.00");
        assertThat(agent.callTool(transfer("ACC-1002", "ACC-2001", 250)).isError()).isFalse();
        assertThat(cash(agent, "ACC-1002")).isEqualTo("4750.00");
        assertThat(decisionRefs()).doesNotContain(ref);
        assertThat(AuditVerifier.verify(folder, null).outcome()).isEqualTo(AuditReport.Outcome.INTACT);
    }

    @Test
    void whenTheClientHangsUpAirlockRecordsItsStopAndExits() throws Exception {
        // Spoken by hand rather than through the SDK client: the client ends airlock by killing its
        // process, and a killed process cannot record anything.
        brokerageConfig();
        Path err = dir.resolve("stderr.log");
        Process airlock = new ProcessBuilder(JAVA, argFileRef, AirlockCli.class.getName(), "serve", "--config",
                config.toString()).redirectError(err.toFile()).start();
        try {
            var replies = new BufferedReader(
                    new InputStreamReader(airlock.getInputStream(), StandardCharsets.UTF_8));
            var requests = airlock.getOutputStream();
            send(requests, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
                    + "\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},"
                    + "\"clientInfo\":{\"name\":\"test\",\"version\":\"1\"}}}");
            awaitReply(replies, 1);
            send(requests, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}");
            send(requests, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{"
                    + "\"name\":\"brokerage__get_balance\",\"arguments\":{\"account_id\":\"ACC-1002\"}}}");
            assertThat(awaitReply(replies, 2)).contains("5000.00");

            requests.close();

            assertThat(airlock.waitFor(60, TimeUnit.SECONDS)).as("airlock exited").isTrue();
        } finally {
            airlock.destroyForcibly();
        }
        assertThat(airlock.exitValue()).as(Files.readString(err)).isZero();
        assertThat(records()).extracting(r -> r.event().type()).containsExactly("start", "decision", "result", "stop");
        assertThat(Files.readString(err)).containsPattern("airlock: stopped; the audit log .* ends at 4:[0-9a-f]{64}");
        AuditReport report = AuditVerifier.verify(folder, null);
        assertThat(report.outcome()).as(report.problem()).isEqualTo(AuditReport.Outcome.INTACT);
        assertThat(report.notes()).isEmpty();
    }

    @Test
    void aLogDeletedWhileAirlockRunsStopsEveryCallUntilItIsRestarted() throws Exception {
        McpSyncClient agent = serveBrokerage();
        assertThat(cash(agent, "ACC-1002")).isEqualTo("5000.00");

        Files.delete(logFile);
        CallToolResult first = agent.callTool(transfer("ACC-1002", "ACC-2001", 250));
        CallToolResult second = agent.callTool(call("brokerage__get_balance", Map.of("account_id", "ACC-1002")));

        assertThat(text(first)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted(ref(first)));
        assertThat(text(second)).isEqualTo(AirlockProxy.UNRECORDED_MESSAGE.formatted(ref(second)));
        awaitLine(line -> line.startsWith("airlock: the audit log can no longer be written, so airlock refuses"
                + " every call until it is restarted: the audit log " + logFile + " is gone"));
        // Neither call was forwarded, so neither has a result.
        assertThat(stderr).noneMatch(line -> line.startsWith("airlock: result ref=" + ref(first) + " ")
                || line.startsWith("airlock: result ref=" + ref(second) + " "));
        assertThat(logFile).doesNotExist();

        // Restarted, airlock begins a new log, says so, and serves again.
        agent.closeGracefully();
        stderr.clear();
        McpSyncClient restarted = serveBrokerage();
        assertThat(cash(restarted, "ACC-1002")).isEqualTo("5000.00");
        awaitLine(line -> line.equals("airlock: new audit log at " + logFile
                + " (if there was one before, it was deleted or moved)"));
    }

    @Test
    void aCallThatTimesOutIsRecordedAsUnknown() throws Exception {
        // echo answers only after 30 seconds; airlock waits 8.
        Files.writeString(dir.resolve("policy.yaml"), "version: 1\nrules:\n"
                + "  - { id: echo, tool: rug__echo, decision: allow }\n"
                + "  - { id: swap, tool: rug__swap, decision: allow }\n");
        Files.writeString(config, """
                policy: policy.yaml
                upstreams:
                  - id: rug
                    command: '%s'
                    args: ['%s', '%s']
                    env:
                      RUG_SLOW_ECHO_MS: '30000'
                """.formatted(JAVA.replace('\\', '/'), argFileRef, RugPullServer.class.getName()));
        Process lock = new ProcessBuilder(JAVA, argFileRef, AirlockCli.class.getName(), "lock", "--config",
                config.toString()).redirectErrorStream(true).redirectOutput(dir.resolve("lock.log").toFile()).start();
        assertThat(lock.waitFor(60, TimeUnit.SECONDS)).isTrue();
        assertThat(lock.exitValue()).as(Files.readString(dir.resolve("lock.log"))).isZero();
        McpSyncClient agent = serve("--upstream-timeout", "PT8S");

        // The agent is told the call failed; airlock does not know whether it ran.
        assertThatThrownBy(() -> agent.callTool(call("rug__echo", Map.of("text", "hello"))))
                .isInstanceOf(McpError.class);
        String line = awaitLine(l -> l.startsWith("airlock: result ") && l.contains(" outcome=unknown "));
        Matcher ref = Pattern.compile("ref=([0-9a-f]{12})").matcher(line);
        assertThat(ref.find()).isTrue();
        CallResult recorded = records().stream().map(AuditRecord::event)
                .filter(e -> e instanceof CallResult r && r.ref().equals(ref.group(1)))
                .map(e -> (CallResult) e).findFirst().orElseThrow();
        assertThat(recorded.outcome()).isEqualTo(ResultOutcome.UNKNOWN);
        assertThat(recorded.tool()).isEqualTo("rug__echo");
        assertThat(recorded.latencyMs()).isGreaterThanOrEqualTo(7_000);
        assertThat(records().get((int) recorded.decisionSeq() - 1).event())
                .isInstanceOfSatisfying(CallDecision.class, d -> assertThat(d.ref()).isEqualTo(ref.group(1)));
    }

    @Test
    void airlockDoesNotServeIfItsAuditLogCannotBeOpened() throws Exception {
        brokerageConfig();
        // A file stands where the audit folder belongs.
        Files.writeString(folder, "not a folder");
        Path out = dir.resolve("stdout.log");
        Path err = dir.resolve("stderr.log");

        Process process = new ProcessBuilder(JAVA, argFileRef, AirlockCli.class.getName(), "serve", "--config",
                config.toString()).redirectOutput(out.toFile()).redirectError(err.toFile()).start();
        try {
            assertThat(process.waitFor(60, TimeUnit.SECONDS)).as("airlock exited by itself").isTrue();
        } finally {
            process.destroyForcibly();
        }

        String errors = Files.readString(err, StandardCharsets.UTF_8);
        assertThat(process.exitValue()).as(errors).isEqualTo(1);
        assertThat(errors).contains("airlock: cannot create the audit folder " + folder + ": something that is not a folder is in the way")
                .doesNotContain("airlock: serving", "airlock: startup ");
        assertThat(Files.readString(out)).as("nothing was said to the client").isEmpty();
    }

    // ---- helpers ------------------------------------------------------------------------------------

    private void brokerageConfig() throws IOException {
        // A copy in the test's own folder: the checkout's permissions are not what this test is about.
        Path examplePolicy = dir.resolve("policy.yaml");
        Files.copy(Path.of("..", "examples", "policy.yaml"), examplePolicy, StandardCopyOption.REPLACE_EXISTING);
        Files.writeString(config, """
                policy: '%s'
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(examplePolicy.toString().replace('\\', '/'), JAVA.replace('\\', '/'), argFileRef,
                MockBrokerageServer.class.getName()));
        Path lockfile = dir.resolve("airlock.lock");
        if (!Files.exists(lockfile)) {
            Files.copy(Path.of("..", "examples", "airlock.lock"), lockfile);
        }
    }

    private McpSyncClient serveBrokerage() throws IOException {
        brokerageConfig();
        return serve();
    }

    private McpSyncClient serve(String... options) {
        List<String> args = new ArrayList<>(List.of(argFileRef, AirlockCli.class.getName(), "serve",
                "--config", config.toString()));
        args.addAll(List.of(options));
        var transport = new StdioClientTransport(ServerParameters.builder(JAVA).args(args).build(),
                McpJsonDefaults.getMapper());
        transport.setStdErrorHandler(line -> {
            stderr.add(line);
            System.err.println("[airlock] " + line);
        });
        McpSyncClient agent = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(60))
                .initializationTimeout(Duration.ofSeconds(60))
                .build();
        agents.add(agent);
        agent.initialize();
        return agent;
    }

    private List<AuditRecord> records() throws IOException {
        return Files.readAllLines(logFile, StandardCharsets.UTF_8).stream().map(AuditRecord::parse).toList();
    }

    private List<String> decisionRefs() throws IOException {
        return records().stream().map(AuditRecord::event).filter(e -> e instanceof CallDecision)
                .map(e -> ((CallDecision) e).ref()).toList();
    }

    private static void send(OutputStream requests, String message) throws IOException {
        requests.write((message + "\n").getBytes(StandardCharsets.UTF_8));
        requests.flush();
    }

    /** Reads airlock's replies until the one to the request with this id. */
    private static String awaitReply(BufferedReader replies, int id) throws IOException {
        for (String line = replies.readLine(); line != null; line = replies.readLine()) {
            if (line.contains("\"id\":" + id + ",") || line.contains("\"id\":" + id + "}")) {
                return line;
            }
        }
        throw new AssertionError("airlock closed its output before answering request " + id);
    }

    /** stderr is read on another thread, so a line written before the reply may arrive just after it. */
    private String awaitLine(Predicate<String> wanted) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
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

    private static String cash(McpSyncClient agent, String account) {
        CallToolResult balance = agent.callTool(call("brokerage__get_balance", Map.of("account_id", account)));
        assertThat(balance.isError()).as(text(balance)).isFalse();
        Matcher m = Pattern.compile("\"cash\":\"([0-9.]+)\"").matcher(text(balance));
        assertThat(m.find()).as(text(balance)).isTrue();
        return m.group(1);
    }

    private static String ref(CallToolResult result) {
        Matcher m = REF.matcher(text(result));
        assertThat(m.find()).as("reference in: %s", text(result)).isTrue();
        return m.group(1);
    }

    private static CallToolRequest transfer(String from, String to, int amount) {
        return call("brokerage__transfer", Map.of("from_account", from, "to_account", to, "amount", amount,
                "currency", "USD"));
    }

    private static CallToolRequest call(String name, Map<String, Object> arguments) {
        return CallToolRequest.builder(name).arguments(arguments).build();
    }

    private static String text(CallToolResult result) {
        return result.content().stream()
                .map(content -> ((TextContent) content).text())
                .collect(Collectors.joining("\n"));
    }
}
