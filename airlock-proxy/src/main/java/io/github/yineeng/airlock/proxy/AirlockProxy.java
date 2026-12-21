package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.canonical.CanonicalJsonException;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.Decision;
import io.github.yineeng.airlock.core.policy.Evaluation;
import io.github.yineeng.airlock.core.policy.Policy;
import io.github.yineeng.airlock.core.policy.PolicyEngine;
import io.github.yineeng.airlock.core.policy.PolicyException;
import io.github.yineeng.airlock.core.policy.PolicyToolCheck;
import io.github.yineeng.airlock.core.policy.ToolCall;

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
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import tools.jackson.databind.DeserializationFeature;

/**
 * The MCP server face of airlock. It advertises every upstream tool under a namespaced name and
 * routes each {@code tools/call} through {@link #handle(CallToolRequest)}, the single place where
 * a call is resolved, decided on, audited and forwarded.
 */
public final class AirlockProxy {

    /** What the agent sees when a call is denied. It says nothing about which rule or limit applied. */
    static final String DENIED_MESSAGE = "airlock blocked this call because the policy does not allow it. Reference: %s";

    /** What the agent sees when a call needs approval. Approvals arrive in M2; until then nothing is forwarded. */
    static final String APPROVAL_MESSAGE = "airlock did not make this call because it needs human approval, "
            + "and approvals are not available in this version. Reference: %s";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final ToolRegistry registry;
    private final Forwarder upstreams;
    private final PolicyEngine engine;
    private final AuditSink audit;
    private final Supplier<String> refs;

    /** Sends an allowed call to its upstream. {@link UpstreamConnections#call} in production. */
    @FunctionalInterface
    interface Forwarder {
        CallToolResult call(String serverId, String toolName, Map<String, Object> arguments);
    }

    AirlockProxy(ToolRegistry registry, Forwarder upstreams, PolicyEngine engine, AuditSink audit,
            Supplier<String> refs) {
        this.registry = registry;
        this.upstreams = upstreams;
        this.engine = engine;
        this.audit = audit;
        this.refs = refs;
    }

    /**
     * Aggregates the upstream tools, checks the policy against them and starts serving them over
     * the given streams. Nothing is served if the check fails.
     *
     * @param policySource where the policy came from, used in error messages
     * @return the running server; close it to stop serving
     * @throws PolicyException if the policy names tools or fields the upstreams do not have, or
     *     checks a field in a way its schema rules out
     */
    public static McpSyncServer start(UpstreamConnections upstreams, Policy policy, String policySource,
            AuditSink audit, InputStream in, OutputStream out) {
        ToolRegistry registry = new ToolRegistry();
        Map<String, McpSchema.Tool> exposed = new LinkedHashMap<>();
        for (Map.Entry<String, List<McpSchema.Tool>> entry : upstreams.listTools().entrySet()) {
            String serverId = entry.getKey();
            for (McpSchema.Tool tool : entry.getValue()) {
                try {
                    ToolRegistry.RoutedTool route = registry.register(serverId, tool.name());
                    exposed.put(route.exposedName(), renamed(tool, route.exposedName()));
                } catch (IllegalArgumentException e) {
                    System.err.println("airlock: skipping tool from '" + serverId + "': " + e.getMessage());
                }
            }
        }

        // A rule for a tool or field that does not exist would never apply. Fail before serving
        // rather than discover it on the first real call.
        Map<String, Map<String, Object>> schemas = new LinkedHashMap<>();
        exposed.forEach((name, tool) -> schemas.put(name, tool.inputSchema()));
        PolicyToolCheck.check(policy, schemas, policySource);

        AirlockProxy proxy = new AirlockProxy(registry, upstreams::call, new PolicyEngine(policy), audit,
                AirlockProxy::newRef);

        // Every inbound line is checked before the SDK reads it, and airlock's error replies share
        // stdout with the SDK's replies without ever splitting one.
        LineAtomicOutputStream replies = new LineAtomicOutputStream(out);
        InputStream checked = new InboundMessageGate(in, replies, InboundMessageGate.DEFAULT_MAX_MESSAGE_BYTES,
                message -> System.err.println("airlock: " + message));

        var server = McpServer.sync(new StdioServerTransportProvider(exactNumbersMapper(), checked, replies))
                .serverInfo("airlock", "0.1.0")
                .capabilities(McpSchema.ServerCapabilities.builder().tools(false).build())
                // The SDK would otherwise check arguments against the advertised schema and answer
                // with its own error text. The policy engine is the gate: it denies wrong types
                // itself, and the upstream still validates what it receives.
                .validateToolInputs(false);
        exposed.values().forEach(tool -> server.toolCall(tool, (exchange, request) -> proxy.handle(request)));
        return server.build();
    }

    /** The request path for one tool call. */
    CallToolResult handle(CallToolRequest request) {
        // 1. Resolve the exposed name to an upstream server and tool. The SDK already answers
        //    unknown names itself; this is a second line of defence.
        ToolRegistry.RoutedTool route = registry.resolve(request.name()).orElse(null);
        if (route == null) {
            return errorResult("unknown tool: " + request.name());
        }
        String ref = refs.get();

        // 2. Copy the arguments, fingerprint the copy and decide on the copy. The copy is also
        //    what gets forwarded, so what was decided on is exactly what is sent.
        ToolCall call = null;
        CallFingerprint fingerprint = null;
        Evaluation evaluation;
        try {
            call = new ToolCall(route.exposedName(), request.arguments() == null ? Map.of() : request.arguments());
            fingerprint = CallFingerprint.of(call);
            evaluation = engine.evaluate(call);
        } catch (CanonicalJsonException e) {
            evaluation = new Evaluation(Decision.DENY, List.of(),
                    "denied because the call cannot be fingerprinted: " + e.getMessage());
        } catch (RuntimeException e) {
            // Fail closed: a call that could not be checked is never forwarded.
            evaluation = new Evaluation(Decision.DENY, List.of(),
                    "denied because checking the call failed unexpectedly (" + e.getClass().getSimpleName() + ")");
        }

        // 3. Record the decision before anything is forwarded. If this throws, nothing is sent.
        audit.decision(ref, route, evaluation, fingerprint);

        switch (evaluation.decision()) {
            case DENY:
                return errorResult(DENIED_MESSAGE.formatted(ref));
            case REQUIRE_APPROVAL:
                return errorResult(APPROVAL_MESSAGE.formatted(ref));
            case ALLOW:
                break;
            default:
                throw new IllegalStateException("unhandled decision " + evaluation.decision());
        }

        // 4. Forward the checked copy, then record the outcome.
        long started = System.nanoTime();
        boolean failed = true;
        try {
            CallToolResult result = upstreams.call(route.serverId(), route.upstreamName(), call.arguments());
            failed = Boolean.TRUE.equals(result.isError());
            return result;
        } finally {
            audit.result(ref, route, failed, (System.nanoTime() - started) / 1_000_000);
        }
    }

    /** A short random id that ties what the agent was told to the audit record. */
    static String newRef() {
        byte[] bytes = new byte[6];
        RANDOM.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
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
