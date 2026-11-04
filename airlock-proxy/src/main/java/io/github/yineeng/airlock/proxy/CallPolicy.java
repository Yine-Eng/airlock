package io.github.yineeng.airlock.proxy;

import java.util.Map;

/**
 * Provisional M0 seam for the policy decision. It is replaced in M1 by the policy engine in
 * airlock-core, whose interface and decision type are designed there; nothing should build on
 * this shape.
 */
@FunctionalInterface
public interface CallPolicy {

    boolean allows(ToolRegistry.RoutedTool tool, Map<String, Object> arguments);

    /** M0 pass-through: every call is allowed. */
    static CallPolicy allowAll() {
        return (tool, arguments) -> true;
    }
}
