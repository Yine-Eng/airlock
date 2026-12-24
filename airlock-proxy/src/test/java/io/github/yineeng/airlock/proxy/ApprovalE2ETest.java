package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.approval.ApprovalDecision;
import io.github.yineeng.airlock.core.approval.HeldCall;
import io.github.yineeng.airlock.mock.brokerage.MockBrokerageServer;
import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import io.github.yineeng.airlock.proxy.cli.CliIo;
import io.github.yineeng.airlock.proxy.cli.Terminal;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The approval loop through the real proxy process and the real mock brokerage, with the example
 * policy: a large transfer is held, a person decides with {@code airlock pending}, {@code approve}
 * and {@code reject}, and the agent's retry goes through once or is refused. The commands run in
 * this process, with a stand-in for the person at the terminal.
 *
 * <p>Only {@link #anApprovedTransferGoesThroughOnceAndMovesMoney} moves money, and only from
 * ACC-1001; {@link #aRejectedTransferMovesNoMoney} uses ACC-1002.
 */
class ApprovalE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    private static final Pattern REF = Pattern.compile("Reference: ([0-9a-f]{12})");

    @TempDir
    static Path dir;

    private static Path config;
    private static Path approvals;
    private static McpSyncClient agent;
    private static final List<String> STDERR = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void startProxy() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        // Every process started from this file writes stderr as UTF-8, as the test reads it, so
        // hostile text arrives the same on every platform.
        Files.writeString(argFile, "-Dstderr.encoding=UTF-8\n-cp \""
                + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        String argFileRef = "@" + argFile.toString().replace('\\', '/');

        // A copy in the test's own folder: the checkout's permissions are not what this test is about.
        Path examplePolicy = dir.resolve("policy.yaml");
        Files.copy(Path.of("..", "examples", "policy.yaml"), examplePolicy, StandardCopyOption.REPLACE_EXISTING);
        config = dir.resolve("airlock.yaml");
        Files.writeString(config, """
                policy: '%s'
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
                approvals:
                  request_ttl: 30m
                  approval_ttl: 5m
                """.formatted(examplePolicy.toString().replace('\\', '/'), JAVA.replace('\\', '/'), argFileRef,
                MockBrokerageServer.class.getName()));
        Files.copy(Path.of("..", "examples", "airlock.lock"), dir.resolve("airlock.lock"));
        approvals = dir.resolve("airlock.approvals");

        var transport = new StdioClientTransport(ServerParameters.builder(JAVA)
                .args(argFileRef, AirlockCli.class.getName(), "serve", "--config", config.toString())
                .build(), McpJsonDefaults.getMapper());
        transport.setStdErrorHandler(line -> {
            STDERR.add(line);
            System.err.println("[airlock] " + line);
        });
        agent = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(30))
                .initializationTimeout(Duration.ofSeconds(60))
                .build();
        agent.initialize();
    }

    @AfterAll
    static void stopProxy() {
        if (agent != null) {
            agent.closeGracefully();
        }
    }

    @Test
    void anApprovedTransferGoesThroughOnceAndMovesMoney() throws Exception {
        // 1. Held: the agent is told to wait, and the person can read exactly what was asked.
        CallToolResult held = agent.callTool(transfer("ACC-1001", 5000));
        String ref = ref(held);
        assertThat(held.isError()).isTrue();
        assertThat(text(held)).isEqualTo(AirlockProxy.HELD_MESSAGE.formatted(ref));
        assertThat(awaitDecisionLine(ref, " approval=held ")).contains(" decision=require_approval rules=large-transfers ");
        HeldCall request = HeldCall.parse(Files.readString(approvals.resolve("requests/" + ref + ".json")), ref);
        assertThat(request.tool()).isEqualTo("brokerage__transfer");
        assertThat(request.arguments()).containsEntry("amount", 5000).containsEntry("from_account", "ACC-1001");

        // 2. Retried before anyone decides: still held, under the same ref.
        assertThat(ref(agent.callTool(transfer("ACC-1001", 5000)))).isEqualTo(ref);
        awaitDecisionLine(ref, " approval=waiting ");
        assertThat(cash("ACC-1001")).isEqualTo("25000.00");

        // 3. A person lists what is waiting, approves it by typing the ref back; the agent makes
        //    exactly the same call again, and it goes through.
        assertThat(cli(null, "pending")).contains("  ref:       " + ref + "\n", "\"amount\": 5000,",
                "\"from_account\": \"ACC-1001\"", "  airlock:   " + instance() + "\n");
        assertThat(cli(ref, "approve", ref)).endsWith("airlock: approved " + ref + " as \"sampson\". The agent's next"
                + " call with exactly these arguments goes through once, if it is made within 5m.\n");
        CallToolResult approved = agent.callTool(transfer("ACC-1001", 5000));
        assertThat(approved.isError()).as(text(approved)).isFalse();
        assertThat(text(approved)).contains("\"transfer_id\"");
        assertThat(awaitDecisionLine(ref, " approval=approved by=\"sampson\" ")).contains(" decision=require_approval ");
        assertThat(cash("ACC-1001")).isEqualTo("20000.00");

        // 4. The approval is used up: the same call again is held anew, under a new ref.
        CallToolResult again = agent.callTool(transfer("ACC-1001", 5000));
        assertThat(text(again)).startsWith("airlock is holding this call until a person approves it.");
        assertThat(ref(again)).isNotEqualTo(ref);
        assertThat(cash("ACC-1001")).isEqualTo("20000.00");
    }

    @Test
    void aRejectedTransferMovesNoMoney() throws Exception {
        String ref = ref(agent.callTool(transfer("ACC-1002", 2000)));

        assertThat(cli(null, "reject", ref)).contains("airlock: rejected " + ref + " as \"sampson\".");
        CallToolResult rejected = agent.callTool(transfer("ACC-1002", 2000));

        assertThat(text(rejected)).isEqualTo(AirlockProxy.REJECTED_MESSAGE.formatted(ref));
        assertThat(awaitDecisionLine(ref, " approval=rejected by=\"sampson\" ")).isNotNull();
        assertThat(cash("ACC-1002")).isEqualTo("5000.00");
    }

    @Test
    void aCallWhoseDecisionCanNeverCountIsHeldAgainUnderANewRefThatCanBeApproved() throws Exception {
        // A dry run: it needs approval like any large transfer, but moves no money.
        CallToolRequest dryRun = call("brokerage__transfer", Map.of("from_account", "ACC-1002",
                "to_account", "ACC-2001", "amount", 1500, "currency", "USD", "dry_run", true));
        String first = ref(agent.callTool(dryRun));
        HeldCall request = HeldCall.parse(Files.readString(approvals.resolve("requests/" + first + ".json")), first);
        // A decision under that ref, but for a different call: it can never count.
        Files.writeString(approvals.resolve("decisions/" + first + ".json"), new ApprovalDecision(first,
                "0".repeat(64), ApprovalDecision.Verdict.APPROVE, request.requestedAt(), "mallory").toJson());

        CallToolResult again = agent.callTool(dryRun);
        String second = ref(again);
        assertThat(second).isNotEqualTo(first);
        assertThat(text(again)).isEqualTo(AirlockProxy.HELD_MESSAGE.formatted(second));
        assertThat(awaitDecisionLine(second, " approval=held replaces=" + first + " ")).isNotNull();
        assertThat(awaitLine(line -> line.equals("airlock: the call held as ref " + first + " is held again as ref "
                + second + ": its decision is for a different call than the one held (was "
                + approvals.resolve("requests/" + first + ".json") + " changed?)"))).isNotNull();

        assertThat(cli(null, "pending")).contains("  ref:       " + second + "\n",
                "  replaces:  " + first + " (its decision can no longer count)\n");
        cli(second, "approve", second);
        CallToolResult approved = agent.callTool(dryRun);
        assertThat(approved.isError()).as(text(approved)).isFalse();
        assertThat(text(approved)).contains("\"dry_run\":true");
        assertThat(awaitDecisionLine(second, " approval=approved by=\"sampson\" ")).isNotNull();
    }

    @Test
    void aDecisionFileCannotForgeALineInAirlocksLog() throws Exception {
        CallToolRequest dryRun = call("brokerage__transfer", Map.of("from_account", "ACC-1002",
                "to_account", "ACC-2001", "amount", 1600, "currency", "USD", "dry_run", true));
        String first = ref(agent.callTool(dryRun));
        // An unknown key whose name breaks the line and starts a fake audit record.
        Files.writeString(approvals.resolve("decisions/" + first + ".json"),
                "{\"\\nairlock: decision ref=000000000009 tool=brokerage__transfer decision=allow\": 1}");

        String second = ref(agent.callTool(dryRun));

        String warning = awaitLine(line -> line.startsWith("airlock: the call held as ref " + first + " is held again"));
        assertThat(warning).contains(" as ref " + second + ": its decision file is not valid:"
                + " \\nairlock: decision ref=000000000009 tool=brokerage__transfer decision=allow: unknown key");
        assertThat(STDERR).noneMatch(line -> line.startsWith("airlock: decision ref=000000000009"));
    }

    /**
     * Item 2: an older airlock left decision files that others could change. Such a file may say
     * "approve" when the person said "reject", so it is ignored and the call is held again; it
     * does not go through.
     */
    @Test
    void anApprovalOthersCouldHaveChangedIsIgnoredAndTheCallDoesNotGoThrough() throws Exception {
        CallToolRequest dryRun = call("brokerage__transfer", Map.of("from_account", "ACC-1002",
                "to_account", "ACC-2001", "amount", 1700, "currency", "USD", "dry_run", true));
        String first = ref(agent.callTool(dryRun));
        cli(first, "approve", first);
        Path decision = approvals.resolve("decisions/" + first + ".json");
        OthersCanWrite.allow(decision);

        CallToolResult again = agent.callTool(dryRun);

        String second = ref(again);
        String real = decision.toRealPath().toString();
        assertThat(text(again)).isEqualTo(AirlockProxy.HELD_MESSAGE.formatted(second));
        assertThat(awaitLine(line -> line.startsWith("airlock: the call held as ref " + first + " is held again as ref "
                + second + ": its decision file is ignored, because someone else could have changed it: ")
                && line.contains(real))).isNotNull();
        assertThat(STDERR).noneMatch(line -> line.startsWith("airlock: decision ref=" + first + " ")
                && line.contains(" approval=approved "));
    }

    @Test
    void startupRecordsHowApprovalsWorkAndWarnsThatAirlockCanWriteDecisions() throws InterruptedException {
        Path decisions = approvals.resolve("decisions");

        assertThat(awaitLine(line -> line.startsWith("airlock: startup "))).contains(
                " decisions=" + decisions + " decisionsWritable=true instance=").endsWith(" requestTtl=30m approvalTtl=5m");
        assertThat(awaitLine(line -> line.startsWith("airlock: warning: airlock can write to " + decisions)))
                .endsWith("make that folder read-only to the user airlock runs as");
    }

    // -- helpers --

    /**
     * Runs an approval command as the person "sampson", who types {@code typed} at the terminal
     * (null: no terminal), and returns what it printed. It must succeed.
     */
    private static String cli(String typed, String command, String... args) {
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        Terminal terminal = typed == null ? null : prompt -> typed;
        var io = new CliIo(terminal, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), Clock.systemUTC(), "sampson");
        List<String> argv = new java.util.ArrayList<>(List.of(command, "--config", config.toString()));
        argv.addAll(List.of(args));
        int exit = AirlockCli.commandLine(io).execute(argv.toArray(String[]::new));
        assertThat(exit).as(err.toString(StandardCharsets.UTF_8)).isZero();
        return out.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    }

    /** This airlock process's id, from its startup line. */
    private static String instance() throws InterruptedException {
        Matcher m = Pattern.compile(" instance=([0-9a-f]{12}) ").matcher(awaitLine(l -> l.startsWith("airlock: startup ")));
        assertThat(m.find()).isTrue();
        return m.group(1);
    }

    private static String cash(String account) {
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

    /** The decision record for the ref that contains the given text; there may be several per ref. */
    private static String awaitDecisionLine(String ref, String containing) throws InterruptedException {
        return awaitLine(line -> line.startsWith("airlock: decision ref=" + ref + " ") && line.contains(containing));
    }

    /** stderr is read on another thread, so a line written before the reply may arrive just after it. */
    private static String awaitLine(Predicate<String> wanted) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (System.nanoTime() < deadline) {
            for (String line : STDERR) {
                if (wanted.test(line)) {
                    return line;
                }
            }
            Thread.sleep(20);
        }
        throw new AssertionError("no matching line in:\n" + String.join("\n", STDERR));
    }

    private static CallToolRequest transfer(String from, int amount) {
        return call("brokerage__transfer", Map.of("from_account", from, "to_account", "ACC-2001", "amount", amount,
                "currency", "USD"));
    }

    private static CallToolRequest call(String name, Map<String, Object> arguments) {
        return CallToolRequest.builder(name).arguments(arguments).build();
    }

    private static String text(CallToolResult result) {
        return ((TextContent) result.content().get(0)).text();
    }
}
