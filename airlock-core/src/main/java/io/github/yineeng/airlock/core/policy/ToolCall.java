package io.github.yineeng.airlock.core.policy;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * One tool call to decide on.
 *
 * <p>Arguments are parsed JSON: strings, booleans, numbers, {@code null}, maps and lists. The
 * top-level map is copied, so changing the caller's map afterwards cannot change what was decided
 * on. Nested maps and lists are not copied; callers must not change them.
 *
 * @param tool the exposed tool name, e.g. {@code brokerage__transfer}
 * @param arguments the call's arguments
 */
public record ToolCall(String tool, Map<String, Object> arguments) {

    public ToolCall {
        Objects.requireNonNull(tool, "tool");
        // Not Map.copyOf: that rejects null values, and {"memo": null} must reach the checker.
        arguments = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(arguments, "arguments")));
    }
}
