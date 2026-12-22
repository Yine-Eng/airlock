package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpSchema;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Turns the upstreams' tool lists into what airlock exposes, locks and compares. */
public final class UpstreamTools {

    private UpstreamTools() {
    }

    /** One upstream tool under the name airlock exposes it as. */
    public record Exposed(ToolRegistry.RoutedTool route, McpSchema.Tool tool) {
    }

    /**
     * Every upstream tool that can be exposed, by exposed name, in upstream order. Tools whose
     * name cannot be exposed are skipped with a message on stderr, as they always have been.
     */
    public static Map<String, Exposed> expose(Map<String, List<McpSchema.Tool>> byServer) {
        ToolRegistry names = new ToolRegistry();
        Map<String, Exposed> exposed = new LinkedHashMap<>();
        byServer.forEach((serverId, tools) -> {
            for (McpSchema.Tool tool : tools) {
                try {
                    ToolRegistry.RoutedTool route = names.register(serverId, tool.name());
                    exposed.put(route.exposedName(), new Exposed(route, tool));
                } catch (IllegalArgumentException e) {
                    System.err.println("airlock: skipping tool from '" + serverId + "': " + e.getMessage());
                }
            }
        });
        return exposed;
    }

    /**
     * A tool's definition as parsed JSON: everything about the tool that airlock would show the
     * agent, serialized the way airlock serializes it and read back the way the lockfile is read.
     */
    public static Map<String, Object> definition(McpSchema.Tool tool) {
        try {
            return ToolLockfile.definitionFromJson(McpJsonDefaults.getMapper().writeValueAsString(tool));
        } catch (IOException e) {
            throw new UncheckedIOException("cannot serialize tool " + tool.name(), e);
        }
    }

    /** The definitions of the given tools, by exposed name. */
    public static Map<String, Map<String, Object>> definitions(Map<String, Exposed> exposed) {
        Map<String, Map<String, Object>> definitions = new LinkedHashMap<>();
        exposed.forEach((name, e) -> definitions.put(name, definition(e.tool())));
        return definitions;
    }
}
