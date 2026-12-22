package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Maps the namespaced tool names airlock exposes ({@code brokerage__transfer}) to the upstream
 * server and tool that implement them.
 *
 * <p>Resolution is an exact lookup in a table built at startup, never string splitting at call
 * time, so case variants and spoofed prefixes simply do not resolve.
 */
public final class ToolRegistry {

    public static final String SEPARATOR = "__";

    /** Tool names allowed by the MCP SDK's validator: letters, digits, '_', '-', '.'; 1–128 chars. */
    private static final Pattern MCP_TOOL_NAME = Pattern.compile("[A-Za-z0-9_.-]{1,128}");

    private final Map<String, RoutedTool> byExposedName = new LinkedHashMap<>();

    /** An exposed tool and where calls to it are routed. */
    public record RoutedTool(String exposedName, String serverId, String upstreamName) {
    }

    public static String exposedName(String serverId, String upstreamName) {
        return serverId + SEPARATOR + upstreamName;
    }

    /**
     * Registers an upstream tool.
     *
     * @throws IllegalArgumentException if the resulting name is not a valid MCP tool name or is
     *     already registered
     */
    public RoutedTool register(String serverId, String upstreamName) {
        if (!ConfigLoader.SERVER_ID.matcher(serverId).matches()) {
            throw new IllegalArgumentException("invalid server id: " + LogText.oneLine(serverId));
        }
        String exposed = exposedName(serverId, upstreamName);
        if (!MCP_TOOL_NAME.matcher(exposed).matches()) {
            // The name is the upstream's text and ends up in airlock's log.
            throw new IllegalArgumentException("not a valid MCP tool name: " + LogText.oneLine(exposed));
        }
        RoutedTool route = new RoutedTool(exposed, serverId, upstreamName);
        if (byExposedName.putIfAbsent(exposed, route) != null) {
            throw new IllegalArgumentException("duplicate tool: " + exposed);
        }
        return route;
    }

    public Optional<RoutedTool> resolve(String exposedName) {
        return Optional.ofNullable(byExposedName.get(exposedName));
    }

    public Collection<RoutedTool> all() {
        return Collections.unmodifiableCollection(byExposedName.values());
    }
}
