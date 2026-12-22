package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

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
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Drives the real proxy process over stdio with the SDK client. The proxy in turn launches the
 * mock brokerage as its upstream. A second brokerage process is launched directly to compare
 * proxied results against unproxied ones.
 *
 * <p>Both brokerage processes start from the same seed data. Tests that change state use
 * accounts that the comparison tests do not read, so the tests do not depend on order.
 */
class ProxyPassThroughE2ETest {

    private static final String JAVA = Path.of(System.getProperty("java.home"), "bin", "java").toString();

    @TempDir
    static Path dir;

    private static McpSyncClient proxy;
    private static McpSyncClient direct;

    @BeforeAll
    static void startProcesses() throws IOException {
        // An argument file keeps the long test classpath off the command line (Windows limits it).
        Path argFile = dir.resolve("classpath.args");
        String classpath = System.getProperty("java.class.path").replace('\\', '/');
        Files.writeString(argFile, "-cp \"" + classpath + "\"\n");
        String argFileRef = "@" + argFile.toString().replace('\\', '/');

        // These tests are about passing calls through unchanged, so every tool is allowed outright.
        // The relative path also checks that the policy is found next to the config file.
        Files.writeString(dir.resolve("allow-all.yaml"), """
                version: 1
                rules:
                  - { id: balances, tool: brokerage__get_balance, decision: allow }
                  - { id: orders, tool: brokerage__place_order, decision: allow }
                  - { id: transfers, tool: brokerage__transfer, decision: allow }
                  - { id: accounts, tool: brokerage__update_account, decision: allow }
                """);
        Path config = dir.resolve("airlock.yaml");
        Files.writeString(config, """
                policy: allow-all.yaml
                upstreams:
                  - id: brokerage
                    command: '%s'
                    args: ['%s', '%s']
                """.formatted(JAVA.replace('\\', '/'), argFileRef, MockBrokerageServer.class.getName()));

        TestLock.lock(config);
        proxy = connect(argFileRef, AirlockCli.class.getName(), "serve", "--config", config.toString());
        direct = connect(argFileRef, MockBrokerageServer.class.getName());
    }

    @AfterAll
    static void stopProcesses() {
        if (proxy != null) {
            proxy.closeGracefully();
        }
        if (direct != null) {
            direct.closeGracefully();
        }
    }

    private static McpSyncClient connect(String... args) {
        var transport = new StdioClientTransport(ServerParameters.builder(JAVA).args(args).build(),
                McpJsonDefaults.getMapper());
        transport.setStdErrorHandler(line -> System.err.println("[child] " + line));
        McpSyncClient client = McpClient.sync(transport)
                .requestTimeout(Duration.ofSeconds(30))
                .initializationTimeout(Duration.ofSeconds(60))
                .build();
        client.initialize();
        return client;
    }

    @Test
    void listsNamespacedToolsWithUpstreamSchemas() {
        Map<String, McpSchema.Tool> proxied = byName(proxy.listTools().tools());
        Map<String, McpSchema.Tool> upstream = byName(direct.listTools().tools());

        assertThat(proxied).containsOnlyKeys(
                "brokerage__get_balance", "brokerage__place_order", "brokerage__transfer", "brokerage__update_account");
        upstream.forEach((name, tool) -> {
            McpSchema.Tool exposed = proxied.get("brokerage__" + name);
            assertThat(exposed.inputSchema()).as(name).isEqualTo(tool.inputSchema());
            assertThat(exposed.description()).as(name).isEqualTo(tool.description());
        });
    }

    @Test
    void getBalanceMatchesDirectCall() {
        Map<String, Object> args = Map.of("account_id", "ACC-1002");

        CallToolResult viaProxy = proxy.callTool(call("brokerage__get_balance", args));
        CallToolResult viaDirect = direct.callTool(call("get_balance", args));

        assertThat(viaProxy.isError()).isFalse();
        assertThat(viaProxy).isEqualTo(viaDirect);
        assertThat(text(viaProxy)).contains("\"cash\":\"5000.00\"");
    }

    @Test
    void transferChangesBalanceThroughProxy() {
        CallToolResult transfer = proxy.callTool(call("brokerage__transfer", Map.of(
                "from_account", "ACC-1001", "to_account", "ACC-2001", "amount", 250, "currency", "USD")));

        assertThat(transfer.isError()).as(text(transfer)).isFalse();
        assertThat(text(transfer)).contains("\"transfer_id\":\"TRF-0001\"");

        CallToolResult balance = proxy.callTool(call("brokerage__get_balance",
                Map.of("account_id", "ACC-1001")));
        assertThat(text(balance)).contains("\"cash\":\"24750.00\"");
    }

    @Test
    void upstreamToolErrorsPassThroughUnchanged() {
        Map<String, Object> args = Map.of("account_id", "ACC-9999");

        CallToolResult viaProxy = proxy.callTool(call("brokerage__get_balance", args));
        CallToolResult viaDirect = direct.callTool(call("get_balance", args));

        assertThat(viaProxy.isError()).isTrue();
        assertThat(viaProxy).isEqualTo(viaDirect);
    }

    @Test
    void unknownAndSpoofedToolNamesFailWithoutCrashingTheProxy() {
        for (String name : List.of("brokerage__does_not_exist", "transfer", "BROKERAGE__transfer", "evil__transfer")) {
            assertThatThrownBy(() -> proxy.callTool(call(name, Map.of())))
                    .as(name)
                    .isInstanceOf(McpError.class)
                    .hasMessageContaining("Unknown tool");
        }

        // The proxy is still serving.
        assertThat(proxy.listTools().tools()).hasSize(4);
    }

    private static CallToolRequest call(String name, Map<String, Object> arguments) {
        return CallToolRequest.builder(name).arguments(arguments).build();
    }

    private static Map<String, McpSchema.Tool> byName(List<McpSchema.Tool> tools) {
        return tools.stream().collect(Collectors.toMap(McpSchema.Tool::name, Function.identity()));
    }

    private static String text(CallToolResult result) {
        return result.content().stream()
                .map(content -> ((TextContent) content).text())
                .collect(Collectors.joining("\n"));
    }
}
