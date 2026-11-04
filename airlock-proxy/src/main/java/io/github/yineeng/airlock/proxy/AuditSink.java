package io.github.yineeng.airlock.proxy;

import java.util.Map;

/**
 * Provisional M0 seam for audit records. It is replaced in M3 by the hash-chained audit log in
 * airlock-core. The M0 implementation only writes a line to stderr; it is not durable and not
 * tamper-evident.
 */
public interface AuditSink {

    /** Recorded before a call is forwarded. */
    void decision(ToolRegistry.RoutedTool tool, Map<String, Object> arguments, boolean allowed);

    /** Recorded after the upstream responds or fails. */
    void result(ToolRegistry.RoutedTool tool, boolean error, long latencyMillis);

    /** Writes one line per event to stderr. stdout is reserved for JSON-RPC. */
    static AuditSink stderr() {
        return new AuditSink() {
            @Override
            public void decision(ToolRegistry.RoutedTool tool, Map<String, Object> arguments, boolean allowed) {
                System.err.printf("airlock: decision tool=%s allowed=%s%n", tool.exposedName(), allowed);
            }

            @Override
            public void result(ToolRegistry.RoutedTool tool, boolean error, long latencyMillis) {
                System.err.printf("airlock: result tool=%s error=%s latencyMs=%d%n",
                        tool.exposedName(), error, latencyMillis);
            }
        };
    }
}
