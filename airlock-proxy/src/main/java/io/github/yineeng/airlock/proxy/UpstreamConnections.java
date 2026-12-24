package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.io.LogText;
import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.ServerParameters;
import io.modelcontextprotocol.client.transport.StdioClientTransport;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpSchema;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;

/**
 * Launches each configured upstream MCP server as a subprocess and holds one SDK client per
 * server. Closing this object stops every subprocess.
 */
public final class UpstreamConnections implements AutoCloseable {

    /**
     * The most pages of tools airlock asks one upstream for. A server that keeps naming a next page
     * would otherwise keep airlock starting forever, holding every page in memory.
     */
    static final int MAX_TOOL_PAGES = 100;

    private final Map<String, McpSyncClient> clients;
    private final AtomicBoolean closed = new AtomicBoolean();
    private volatile BiConsumer<String, List<McpSchema.Tool>> toolsChanged = (serverId, tools) -> { };

    private UpstreamConnections(Map<String, McpSyncClient> clients) {
        this.clients = clients;
    }

    /**
     * Starts and initializes every upstream. If any upstream fails to start, the ones already
     * started are stopped and an {@link UpstreamException} says which one failed.
     */
    public static UpstreamConnections connect(List<AirlockConfig.Upstream> upstreams, Duration timeout) {
        Map<String, McpSyncClient> clients = new LinkedHashMap<>();
        UpstreamConnections connections = new UpstreamConnections(clients);
        try {
            for (AirlockConfig.Upstream upstream : upstreams) {
                clients.put(upstream.id(), start(upstream, timeout, connections));
            }
        } catch (RuntimeException e) {
            connections.close();
            throw e;
        }
        return connections;
    }

    private static McpSyncClient start(AirlockConfig.Upstream upstream, Duration timeout,
            UpstreamConnections connections) {
        ServerParameters params = ServerParameters.builder(upstream.command())
                .args(upstream.args())
                .env(upstream.env())
                .build();
        StdioClientTransport transport = new StdioClientTransport(params, McpJsonDefaults.getMapper());
        // Upstream stderr is relayed to ours, prefixed so it is clear which server said what. Each
        // line is escaped, so a server cannot hide its prefix or forge a line of airlock's own.
        transport.setStdErrorHandler(
                line -> System.err.println("[" + upstream.id() + "] " + LogText.oneLine(line)));

        McpSyncClient client = McpClient.sync(transport)
                .clientInfo(McpSchema.Implementation.builder("airlock", "0.1.0").build())
                .requestTimeout(timeout)
                .initializationTimeout(timeout)
                // When the server announces that its tools changed, the SDK fetches the new list
                // (every page) and hands it over here.
                .toolsChangeConsumer(tools -> connections.toolsChanged.accept(upstream.id(), tools))
                .build();
        try {
            client.initialize();
        } catch (RuntimeException e) {
            client.close();
            throw new UpstreamException(upstream.id(), "failed to start", e);
        }
        return client;
    }

    /**
     * Sets who is told when an upstream announces that its tools changed: the server id and its
     * complete new tool list. Replaces any earlier listener.
     */
    public void onToolsChanged(BiConsumer<String, List<McpSchema.Tool>> listener) {
        this.toolsChanged = listener;
    }

    /**
     * Lists every upstream's tools, following pagination, keyed by server id in config order. A
     * missing or empty next cursor ends the list, as in the SDK.
     *
     * @throws UpstreamException if an upstream cannot list them (what it said is in the message,
     *     escaped), repeats a page cursor, or offers more than {@link #MAX_TOOL_PAGES}
     *     pages
     */
    public Map<String, List<McpSchema.Tool>> listTools() {
        Map<String, List<McpSchema.Tool>> result = new LinkedHashMap<>();
        clients.forEach((serverId, client) -> result.put(serverId, listTools(serverId, client)));
        return result;
    }

    private static List<McpSchema.Tool> listTools(String serverId, McpSyncClient client) {
        List<McpSchema.Tool> tools = new ArrayList<>();
        Set<String> cursorsSeen = new HashSet<>();
        String cursor = null;
        for (int pages = 1; ; pages++) {
            McpSchema.ListToolsResult page;
            try {
                page = client.listTools(cursor);
            } catch (RuntimeException e) {
                throw new UpstreamException(serverId, "could not list its tools", e);
            }
            if (page.tools() != null) {
                tools.addAll(page.tools());
            }
            cursor = page.nextCursor();
            if (cursor == null || cursor.isEmpty()) {
                return tools;
            }
            // The cursor itself is not quoted: the upstream chose it, and it could be any length.
            if (!cursorsSeen.add(cursor)) {
                throw new UpstreamException(serverId, "could not list its tools",
                        "it repeated a page cursor after " + pages + " pages");
            }
            if (pages == MAX_TOOL_PAGES) {
                throw new UpstreamException(serverId, "could not list its tools",
                        "it offered more than " + MAX_TOOL_PAGES + " pages");
            }
        }
    }

    /** Calls a tool on an upstream server and returns its result unchanged. */
    public McpSchema.CallToolResult call(String serverId, String toolName, Map<String, Object> arguments) {
        McpSyncClient client = clients.get(serverId);
        if (client == null) {
            throw new IllegalArgumentException("no upstream with id " + serverId);
        }
        return client.callTool(McpSchema.CallToolRequest.builder(toolName).arguments(arguments).build());
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        clients.forEach((serverId, client) -> {
            try {
                client.closeGracefully();
            } catch (RuntimeException e) {
                System.err.println(
                        "airlock: error stopping upstream '" + serverId + "': " + LogText.oneLine(e.getMessage()));
            }
        });
    }
}
