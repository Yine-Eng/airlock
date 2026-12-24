package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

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
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The shipped example policy ({@code examples/policy.yaml}) enforced by the real proxy process in
 * front of the real mock brokerage, driven by the SDK client like an agent would.
 *
 * <p>Starting at all proves the example policy fits the brokerage's tools as approved by the
 * example lockfile, and every call reaching the brokerage proves the lockfile still matches it. Only
 * {@link #smallTransferIsAllowedAndMovesMoney} changes balances, and only ACC-1002 and ACC-2001;
 * every other test checks that ACC-1001 still holds its starting 25000.00.
 */
class PolicyEnforcementE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();
    private static final Pattern REF = Pattern.compile("Reference: ([0-9a-f]{12})");

    @TempDir
    static Path dir;

    private static McpSyncClient agent;
    private static final List<String> STDERR = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void startProxy() throws IOException {
        Path argFile = dir.resolve("classpath.args");
        Files.writeString(argFile, "-cp \"" + System.getProperty("java.class.path").replace('\\', '/') + "\"\n");
        String argFileRef = "@" + argFile.toString().replace('\\', '/');

        // Tests run from the airlock-proxy directory; the example lives at the repository root.
        // A copy in the test's own folder: the checkout's permissions are not what this test is about.
        Path examplePolicy = dir.resolve("policy.yaml");
        Files.copy(Path.of("..", "examples", "policy.yaml"), examplePolicy, StandardCopyOption.REPLACE_EXISTING);
        Path config = dir.resolve("airlock.yaml");
        Files.writeString(config, """
                policy: '%s'
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(examplePolicy.toString().replace('\\', '/'), JAVA.replace('\\', '/'), argFileRef,
                MockBrokerageServer.class.getName()));

        // The committed example lockfile, so these tests also prove it still matches the brokerage.
        Files.copy(Path.of("..", "examples", "airlock.lock"), dir.resolve("airlock.lock"));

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
    void smallTransferIsAllowedAndMovesMoney() throws InterruptedException {
        CallToolResult result = agent.callTool(transfer("ACC-1002", "ACC-2001", 250));

        assertThat(result.isError()).as(text(result)).isFalse();
        assertThat(text(result)).contains("\"transfer_id\"");
        assertThat(cash("ACC-1002")).isEqualTo("4750.00");
        // Allowed calls give the agent no ref, so find the record by what it says.
        awaitAuditLine(line -> line.contains(" tool=brokerage__transfer decision=allow rules=small-transfers "));
    }

    @Test
    void largeTransferIsHeldForApprovalAndMovesNoMoney() throws InterruptedException {
        CallToolResult result = agent.callTool(transfer("ACC-1001", "ACC-2001", 5000));

        assertThat(result.isError()).isTrue();
        assertThat(text(result)).isEqualTo(AirlockProxy.HELD_MESSAGE.formatted(ref(result)));
        assertThat(auditLineFor(ref(result))).contains(" decision=require_approval rules=large-transfers ")
                .contains(" approval=held ");
        assertThat(cash("ACC-1001")).isEqualTo("25000.00");
    }

    @Test
    void hugeTransferIsDeniedAndTheAgentIsNotToldWhichRuleOrLimitApplied() throws InterruptedException {
        CallToolResult result = agent.callTool(transfer("ACC-1001", "ACC-2001", 20000));

        assertThat(result.isError()).isTrue();
        String ref = ref(result);
        assertThat(text(result)).isEqualTo(AirlockProxy.DENIED_MESSAGE.formatted(ref));
        // The operator's record says exactly why, under the same ref the agent was given.
        assertThat(auditLineFor(ref)).contains(" decision=deny rules=huge-transfers ")
                .contains("reason=\"denied by rule huge-transfers\"");
        assertThat(cash("ACC-1001")).isEqualTo("25000.00");
    }

    @Test
    void amountSentAsTextIsDeniedRatherThanConvertedToANumber() throws InterruptedException {
        CallToolResult result = agent.callTool(call("brokerage__transfer", Map.of(
                "from_account", "ACC-1001", "to_account", "ACC-2001", "amount", "500", "currency", "USD")));

        assertThat(result.isError()).isTrue();
        assertThat(auditLineFor(ref(result))).contains(" decision=deny ").contains("amount is text");
        assertThat(cash("ACC-1001")).isEqualTo("25000.00");
    }

    @Test
    void leavingOutTheAmountCanOnlyMakeTheDecisionStricter() throws InterruptedException {
        CallToolResult result = agent.callTool(call("brokerage__transfer", Map.of(
                "from_account", "ACC-1001", "to_account", "ACC-2001", "currency", "USD")));

        assertThat(result.isError()).isTrue();
        assertThat(auditLineFor(ref(result))).contains(" decision=deny rules=huge-transfers ");
    }

    @Test
    void amountJustAboveTheLimitIsNotRoundedDownToIt() throws InterruptedException {
        // Read as a double, 1000.00000000000001 becomes exactly 1000 and small-transfers would
        // allow it. Read exactly, it is above the limit, and it cannot be fingerprinted either.
        CallToolResult result = agent.callTool(call("brokerage__transfer", Map.of(
                "from_account", "ACC-1001", "to_account", "ACC-2001",
                "amount", new BigDecimal("1000.00000000000001"), "currency", "USD")));

        assertThat(result.isError()).isTrue();
        assertThat(auditLineFor(ref(result))).contains(" decision=deny ").contains("cannot be fingerprinted")
                .contains(" sha256=- ");
        assertThat(cash("ACC-1001")).isEqualTo("25000.00");
    }

    @Test
    void callNestedTooDeeplyToFingerprintIsDeniedWithARecordAndNotForwarded() throws InterruptedException {
        // A transfer the rules allow, with a memo 150 lists deep: within the inbound gate's limit
        // (500), so it reaches the proxy, but deeper than a fingerprint accepts (100).
        Object memo = "x";
        for (int i = 0; i < 150; i++) {
            memo = List.of(memo);
        }
        CallToolResult result = agent.callTool(call("brokerage__transfer", Map.of(
                "from_account", "ACC-1001", "to_account", "ACC-2001", "amount", 500, "currency", "USD",
                "memo", memo)));

        assertThat(result.isError()).isTrue();
        String ref = ref(result);
        assertThat(text(result)).isEqualTo(AirlockProxy.DENIED_MESSAGE.formatted(ref));
        assertThat(auditLineFor(ref)).contains(" decision=deny ").contains(" sha256=- ")
                .contains("denied because the call cannot be fingerprinted: $.arguments.memo[0]")
                .contains("nested more than 100 levels deep");
        // The money did not move, so the brokerage never received the call; and airlock recorded no
        // result for it, which it does for every call it forwards.
        assertThat(cash("ACC-1001")).isEqualTo("25000.00");
        assertThat(STDERR).noneMatch(line -> line.startsWith("airlock: result ref=" + ref + " "));
    }

    @Test
    void dryRunOrderIsAllowedButARealOrderNeedsApproval() throws InterruptedException {
        CallToolResult dryRun = agent.callTool(order(true));
        assertThat(dryRun.isError()).as(text(dryRun)).isFalse();
        assertThat(text(dryRun)).contains("\"dry_run\":true");

        CallToolResult real = agent.callTool(order(false));
        assertThat(real.isError()).isTrue();
        assertThat(auditLineFor(ref(real))).contains(" decision=require_approval rules=real-orders ");
    }

    @Test
    void argumentValuesNeverReachTheLog() throws InterruptedException {
        CallToolResult result = agent.callTool(call("brokerage__transfer", Map.of(
                "from_account", "ACC-1001", "to_account", "ACC-2001", "amount", 20000, "currency", "USD",
                "memo", "hunter2-do-not-log")));

        auditLineFor(ref(result));
        assertThat(STDERR).noneMatch(line -> line.contains("hunter2"));
    }

    // -- helpers --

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

    /** The audit line for the call the agent was given this ref for. */
    private static String auditLineFor(String ref) throws InterruptedException {
        return awaitAuditLine(line -> line.startsWith("airlock: decision ref=" + ref + " "));
    }

    /** stderr is read on another thread, so a line written before the reply may arrive just after it. */
    private static String awaitAuditLine(Predicate<String> wanted) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (System.nanoTime() < deadline) {
            for (String line : STDERR) {
                if (line.startsWith("airlock: decision ") && wanted.test(line)) {
                    return line;
                }
            }
            Thread.sleep(20);
        }
        throw new AssertionError("no matching audit line in:\n" + String.join("\n", STDERR));
    }

    private static CallToolRequest transfer(String from, String to, int amount) {
        return call("brokerage__transfer", Map.of("from_account", from, "to_account", to, "amount", amount,
                "currency", "USD"));
    }

    private static CallToolRequest order(boolean dryRun) {
        return call("brokerage__place_order", Map.of("account_id", "ACC-1001", "symbol", "AAPL", "side", "BUY",
                "quantity", 1, "dry_run", dryRun));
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
