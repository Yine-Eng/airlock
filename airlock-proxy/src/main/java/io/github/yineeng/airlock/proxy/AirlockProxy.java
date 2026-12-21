package io.github.yineeng.airlock.proxy;

import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.json.jackson3.JacksonMcpJsonMapper;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.DeserializationFeature;

/**
 * The MCP server face of airlock. It advertises every upstream tool under a namespaced name and
 * routes each {@code tools/call} through {@link #handle(CallToolRequest)}, the single place where
 * a call is resolved, decided on, audited and forwarded.
 */
public final class AirlockProxy {

    private final ToolRegistry registry;
    private final UpstreamConnections upstreams;
    private final CallPolicy policy;
    private final AuditSink audit;

    AirlockProxy(ToolRegistry registry, UpstreamConnections upstreams, CallPolicy policy, AuditSink audit) {
        this.registry = registry;
        this.upstreams = upstreams;
        this.policy = policy;
        this.audit = audit;
    }

    /**
     * Aggregates the upstream tools and starts serving them over the given streams.
     *
     * @return the running server; close it to stop serving
     */
    public static McpSyncServer start(UpstreamConnections upstreams, CallPolicy policy, AuditSink audit,
            InputStream in, OutputStream out) {
        ToolRegistry registry = new ToolRegistry();
        AirlockProxy proxy = new AirlockProxy(registry, upstreams, policy, audit);

        // Every inbound line is checked before the SDK reads it, and airlock's error replies share
        // stdout with the SDK's replies without ever splitting one.
        LineAtomicOutputStream replies = new LineAtomicOutputStream(out);
        InputStream checked = new InboundMessageGate(in, replies, InboundMessageGate.DEFAULT_MAX_MESSAGE_BYTES,
                message -> System.err.println("airlock: " + message));

        var server = McpServer.sync(new StdioServerTransportProvider(exactNumbersMapper(), checked, replies))
                .serverInfo("airlock", "0.1.0")
                .capabilities(McpSchema.ServerCapabilities.builder().tools(false).build())
                // The SDK would otherwise validate arguments against the advertised schema here.
                // airlock forwards arguments untouched in M0; the policy engine becomes the gate in M1.
                .validateToolInputs(false);

        for (Map.Entry<String, List<McpSchema.Tool>> entry : upstreams.listTools().entrySet()) {
            String serverId = entry.getKey();
            for (McpSchema.Tool tool : entry.getValue()) {
                ToolRegistry.RoutedTool route;
                try {
                    route = registry.register(serverId, tool.name());
                } catch (IllegalArgumentException e) {
                    System.err.println("airlock: skipping tool from '" + serverId + "': " + e.getMessage());
                    continue;
                }
                server.toolCall(renamed(tool, route.exposedName()), (exchange, request) -> proxy.handle(request));
            }
        }
        return server.build();
    }

    /** The request path for one tool call. */
    CallToolResult handle(CallToolRequest request) {
        // 1. Resolve the exposed name to an upstream server and tool.
        ToolRegistry.RoutedTool route = registry.resolve(request.name()).orElse(null);
        if (route == null) {
            return errorResult("unknown tool: " + request.name());
        }
        Map<String, Object> arguments = request.arguments() == null ? Map.of() : request.arguments();

        // 2. Decide. M1 replaces this with canonicalization and the policy engine.
        boolean allowed = policy.allows(route, arguments);

        // 3. Record the decision before anything is forwarded.
        audit.decision(route, arguments, allowed);
        if (!allowed) {
            return errorResult("denied: " + route.exposedName());
        }

        // 4. Forward unchanged, then record the outcome.
        long started = System.nanoTime();
        boolean failed = true;
        try {
            CallToolResult result = upstreams.call(route.serverId(), route.upstreamName(), arguments);
            failed = Boolean.TRUE.equals(result.isError());
            return result;
        } finally {
            audit.result(route, failed, (System.nanoTime() - started) / 1_000_000);
        }
    }

    /**
     * The SDK's own JSON settings, except that decimals are read as exact BigDecimal values rather
     * than binary doubles. Tool arguments then reach the policy exactly as the client wrote them:
     * 1000.00000000000001 stays above 1000 instead of rounding down to it.
     */
    static McpJsonMapper exactNumbersMapper() {
        if (!(McpJsonDefaults.getMapper() instanceof JacksonMcpJsonMapper sdkDefault)) {
            throw new IllegalStateException("expected the SDK's Jackson 3 JSON mapper, found "
                    + McpJsonDefaults.getMapper().getClass().getName());
        }
        return new JacksonMcpJsonMapper(sdkDefault.getJsonMapper().rebuild()
                .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
                .build());
    }

    /** Copies an upstream tool definition, changing only its name. */
    private static McpSchema.Tool renamed(McpSchema.Tool tool, String exposedName) {
        return new McpSchema.Tool(exposedName, tool.title(), tool.description(), tool.inputSchema(),
                tool.outputSchema(), tool.annotations(), tool.meta(), tool.icons());
    }

    private static CallToolResult errorResult(String message) {
        return CallToolResult.builder().addTextContent(message).isError(true).build();
    }
}
