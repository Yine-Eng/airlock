package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.approval.ApprovalDecision;
import io.github.yineeng.airlock.core.approval.HeldCall;
import io.github.yineeng.airlock.mock.brokerage.MockBrokerageServer;
import io.github.yineeng.airlock.proxy.cli.AirlockCli;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import io.modelcontextprotocol.spec.McpSchema.TextContent;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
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
 * policy: a large transfer is held, a person decides, and the agent's retry goes through once or
 * is refused. Decisions are written the way {@code airlock approve} and {@code airlock reject}
 * write them, from the request file.
 *
 * <p>Only {@link #anApprovedTransferGoesThroughOnceAndMovesMoney} moves money, and only from
 * ACC-1001; {@link #aRejectedTransferMovesNoMoney} uses ACC-1002.
 */
class ApprovalE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    private static final Pattern REF = Pattern.compile("Reference: ([0-9a-f]{12})");

    @TempDir
    static Path dir;

    private static Path approvals;
    private static McpSyncClient agent;
    private static final List<String> STDERR = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void startProxy() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        Files.writeString(argFile, "-cp \"" + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        String argFileRef = "@" + argFile.toString().replace('\\', '/');

        Path examplePolicy = Path.of("..", "examples", "policy.yaml").toAbsolutePath().normalize();
        Path config = dir.resolve("airlock.yaml");
        Files.writeString(config, """
                policy: '%s'
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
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

        // 3. A person approves; the agent makes exactly the same call again, and it goes through.
        decide(request, ApprovalDecision.Verdict.APPROVE);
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
        HeldCall request = HeldCall.parse(Files.readString(approvals.resolve("requests/" + ref + ".json")), ref);

        decide(request, ApprovalDecision.Verdict.REJECT);
        CallToolResult rejected = agent.callTool(transfer("ACC-1002", 2000));

        assertThat(text(rejected)).isEqualTo(AirlockProxy.REJECTED_MESSAGE.formatted(ref));
        assertThat(awaitDecisionLine(ref, " approval=rejected by=\"sampson\" ")).isNotNull();
        assertThat(cash("ACC-1002")).isEqualTo("5000.00");
    }

    @Test
    void startupSaysWhereDecisionsComeFromAndWarnsThatAirlockCanWriteThem() throws InterruptedException {
        Path decisions = approvals.resolve("decisions");

        assertThat(awaitLine(line -> line.startsWith("airlock: startup "))).endsWith(
                " decisions=" + decisions + " decisionsWritable=true");
        assertThat(awaitLine(line -> line.startsWith("airlock: warning: airlock can write to " + decisions)))
                .endsWith("make that folder read-only to the user airlock runs as");
    }

    // -- helpers --

    /** Decides on a held call the way 'airlock approve' and 'airlock reject' will. */
    private static void decide(HeldCall request, ApprovalDecision.Verdict verdict) throws IOException {
        ApprovalDecision decision = ApprovalDecision.on(request, verdict, "sampson", Instant.now());
        Files.writeString(approvals.resolve("decisions/" + request.ref() + ".json"), decision.toJson());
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
