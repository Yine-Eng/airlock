package io.github.yineeng.airlock.proxy;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.canonical.CanonicalJsonException;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import io.github.yineeng.airlock.core.policy.Decision;
import io.github.yineeng.airlock.core.policy.Evaluation;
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
import io.modelcontextprotocol.spec.McpError;
import io.modelcontextprotocol.spec.McpSchema;
import io.modelcontextprotocol.spec.McpSchema.CallToolRequest;
import io.modelcontextprotocol.spec.McpSchema.CallToolResult;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;
import tools.jackson.databind.DeserializationFeature;

/**
 * The MCP server face of airlock. It advertises every upstream tool under a namespaced name and
 * routes each {@code tools/call} through {@link #handle(CallToolRequest)}, the single place where
 * a call is resolved, decided on, audited and forwarded.
 */
public final class AirlockProxy {

    /** airlock's version, as the MCP server info and the audit log's start record give it. */
    public static final String VERSION = "0.1.0";

    /** What the agent sees when a call is denied. It says nothing about which rule or limit applied. */
    static final String DENIED_MESSAGE = "airlock blocked this call because the policy does not allow it. Reference: %s";

    /**
     * What the agent sees while a call waits for a person. The retry must be the same call: an
     * approval is tied to the exact arguments.
     */
    static final String HELD_MESSAGE = "airlock is holding this call until a person approves it. Reference: %s. "
            + "Once it is approved, make exactly the same call again; a call with any change needs its own approval.";

    /** What the agent sees when a person rejected the call. */
    static final String REJECTED_MESSAGE = "airlock did not make this call because a person rejected it. Reference: %s";

    /** What the agent sees when too many calls are already waiting for a person. */
    static final String FULL_MESSAGE = "airlock did not make this call because it needs human approval and too many "
            + "calls are already waiting for one. Reference: %s";

    /**
     * What the agent sees when the call's decision could not be written to the audit log. Why is
     * on airlock's stderr; the agent learns only that the call was not made.
     */
    static final String UNRECORDED_MESSAGE = "airlock did not make this call because it could not record it in"
            + " its audit log. Reference: %s";

    private static final SecureRandom RANDOM = new SecureRandom();

    private final ToolRegistry registry;
    private final Forwarder upstreams;
    private final PolicyEngine engine;
    private final AuditSink audit;
    private final Supplier<String> refs;
    private final ToolLockfile lockfile;
    private final String lockName;
    private final ApprovalDesk approvals;
    /** Served tools whose definition changed while running. Never emptied. */
    private final Set<String> blocked = ConcurrentHashMap.newKeySet();

    /** Sends an allowed call to its upstream. {@link UpstreamConnections#call} in production. */
    @FunctionalInterface
    interface Forwarder {
        CallToolResult call(String serverId, String toolName, Map<String, Object> arguments);
    }

    AirlockProxy(ToolRegistry registry, Forwarder upstreams, PolicyEngine engine, AuditSink audit,
            Supplier<String> refs, ToolLockfile lockfile, String lockName, ApprovalDesk approvals) {
        this.registry = registry;
        this.upstreams = upstreams;
        this.engine = engine;
        this.audit = audit;
        this.refs = refs;
        this.lockfile = lockfile;
        this.lockName = lockName;
        this.approvals = approvals;
    }

    /**
     * Aggregates the upstream tools, serves the ones the lockfile approves, checks the policy
     * against the approved definitions and starts serving over the given streams. Nothing is
     * served if the check fails.
     *
     * @return the running server; close it to stop serving
     * @throws PolicyException if the policy names tools the lockfile does not approve, or fields
     *     those tools do not have, or checks a field in a way its schema rules out
     * @throws AuditSink.NotRecorded if the start could not be recorded; nothing is served then
     */
    public static McpSyncServer start(UpstreamConnections upstreams, Guardrails guardrails, ApprovalDesk approvals,
            AuditSink audit, InputStream in, OutputStream out) throws AuditSink.NotRecorded {
        ToolLockfile lockfile = guardrails.lockfile();
        String lockName = guardrails.lockfileFile().getFileName().toString();

        // Serve only tools whose definition is exactly the approved one. A changed or new tool
        // stays hidden until a person reviews it with 'airlock lock' and restarts airlock.
        Map<String, UpstreamTools.Exposed> offered = UpstreamTools.expose(upstreams.listTools());
        ToolLockfile.Comparison comparison = lockfile.compare(UpstreamTools.definitions(offered));
        for (String name : comparison.changed()) {
            log("hiding " + name + ": its definition changed since " + lockName
                    + " was written; run 'airlock lock' to review and approve it");
        }
        for (String name : comparison.added()) {
            log("hiding " + name + ": it is not in " + lockName
                    + "; run 'airlock lock' to review and approve it");
        }
        for (String name : comparison.missing()) {
            log("warning: " + name + " is in " + lockName + " but no upstream offers it");
        }

        // The policy is checked against what a person approved, not against whatever the
        // upstreams say today: a changed tool is hidden, it does not stop airlock from starting.
        PolicyToolCheck.check(guardrails.policy(), lockfile.inputSchemas(), "in " + lockName,
                guardrails.policyFile().toString());

        ToolRegistry registry = new ToolRegistry();
        List<McpSchema.Tool> served = new ArrayList<>();
        for (String name : comparison.matching()) {
            UpstreamTools.Exposed exposed = offered.get(name);
            ToolRegistry.RoutedTool route = registry.register(exposed.route().serverId(), exposed.route().upstreamName());
            served.add(renamed(exposed.tool(), route.exposedName()));
        }

        AirlockProxy proxy = new AirlockProxy(registry, upstreams::call, new PolicyEngine(guardrails.policy()), audit,
                AirlockProxy::newRef, lockfile, lockName, approvals);
        upstreams.onToolsChanged(proxy::toolsChanged);

        if (approvals.decisionsWritable()) {
            log("warning: airlock can write to " + approvals.decisionsFolder()
                    + ", so anything running as this user, an upstream tool included, could approve calls;"
                    + " make that folder read-only to the user airlock runs as");
        }

        // Record what is in force before the first call can arrive. If that fails, nothing is served.
        audit.start();

        // Every inbound line is checked before the SDK reads it, and airlock's error replies share
        // stdout with the SDK's replies without ever splitting one.
        LineAtomicOutputStream replies = new LineAtomicOutputStream(out);
        InputStream checked = new InboundMessageGate(in, replies, InboundMessageGate.DEFAULT_MAX_MESSAGE_BYTES,
                AirlockProxy::log);

        var server = McpServer.sync(new StdioServerTransportProvider(exactNumbersMapper(), checked, replies))
                .serverInfo("airlock", VERSION)
                .capabilities(McpSchema.ServerCapabilities.builder().tools(false).build())
                // The SDK would otherwise check arguments against the advertised schema and answer
                // with its own error text. The policy engine is the gate: it denies wrong types
                // itself, and the upstream still validates what it receives.
                .validateToolInputs(false);
        // The agent sees these copies, taken at startup from the approved definitions. If an
        // upstream later rewrites a description, the agent still sees the approved one.
        served.forEach(tool -> server.toolCall(tool, (exchange, request) -> proxy.handle(request)));
        return server.build();
    }

    /**
     * Called when an upstream announces that its tools changed. A served tool whose definition no
     * longer matches the lockfile is blocked until airlock restarts, even if it changes back: a
     * tool that flips between definitions is not to be trusted with either.
     */
    void toolsChanged(String serverId, List<McpSchema.Tool> tools) {
        Map<String, McpSchema.Tool> now = new LinkedHashMap<>();
        for (McpSchema.Tool tool : tools) {
            now.put(ToolRegistry.exposedName(serverId, tool.name()), tool);
        }
        for (ToolRegistry.RoutedTool route : registry.all()) {
            if (!route.serverId().equals(serverId)) {
                continue;
            }
            String name = route.exposedName();
            McpSchema.Tool tool = now.get(name);
            if (tool == null) {
                log("warning: " + name + " is no longer offered by its upstream");
            } else if (!approvedNow(name, tool) && blocked.add(name)) {
                log("blocking " + name + ": its definition changed while airlock was running;"
                        + " it stays blocked until airlock restarts (run 'airlock lock' first to approve the change)");
            }
        }
        for (String name : now.keySet()) {
            if (registry.resolve(name).isEmpty()) {
                log("ignoring " + name + ": it is not served; run 'airlock lock' and restart"
                        + " to review it");
            }
        }
    }

    /**
     * Writes one line to airlock's log on stderr. Messages here can name tools an upstream sent and
     * quote what a client sent, so each is put on one line with {@link LogText#oneLine}.
     */
    private static void log(String message) {
        System.err.println("airlock: " + LogText.oneLine(message));
    }

    private boolean approvedNow(String name, McpSchema.Tool tool) {
        try {
            return lockfile.approves(name, UpstreamTools.definition(tool));
        } catch (RuntimeException e) {
            return false; // a definition that cannot even be read is not the approved one
        }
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
            evaluation = blocked.contains(route.exposedName())
                    ? new Evaluation(Decision.DENY, List.of(), "denied because the definition of "
                            + route.exposedName() + " changed while airlock was running and no longer matches " + lockName)
                    : engine.evaluate(call);
        } catch (CanonicalJsonException e) {
            evaluation = new Evaluation(Decision.DENY, List.of(),
                    "denied because the call cannot be fingerprinted: " + e.getMessage());
        } catch (RuntimeException e) {
            // Fail closed: a call that could not be checked is never forwarded.
            evaluation = new Evaluation(Decision.DENY, List.of(),
                    "denied because checking the call failed unexpectedly (" + e.getClass().getSimpleName() + ")");
        }

        // 3. A call that needs approval is held for a person, refused if a person rejected it, or
        //    let through once if a person approved exactly this call. A held call keeps one ref
        //    across retries, so the agent, the person and the records all name it the same way.
        ApprovalDesk.Outcome approval = null;
        if (evaluation.decision() == Decision.REQUIRE_APPROVAL) {
            String fresh = ref;
            try {
                approval = approvals.hold(fingerprint, () -> fresh);
                ref = switch (approval) {
                    case ApprovalDesk.Held held -> held.ref();
                    case ApprovalDesk.Approved approved -> approved.ref();
                    case ApprovalDesk.Rejected rejected -> rejected.ref();
                    case ApprovalDesk.Full full -> fresh;
                };
            } catch (IOException | RuntimeException e) {
                // Fail closed: a call that cannot be held is denied, not forwarded.
                evaluation = new Evaluation(Decision.DENY, evaluation.matchedRules(),
                        "denied because the call could not be held for approval (" + e.getClass().getSimpleName() + ")");
            }
        }

        // 4. Record the decision before anything is forwarded. If it is not recorded, nothing is
        //    sent (an approval already used up by step 3 is then spent: the person approves again).
        long decisionRecord;
        try {
            decisionRecord = audit.decision(ref, route, evaluation, fingerprint, approval);
        } catch (AuditSink.NotRecorded e) {
            return errorResult(UNRECORDED_MESSAGE.formatted(ref));
        }

        switch (evaluation.decision()) {
            case DENY:
                return errorResult(DENIED_MESSAGE.formatted(ref));
            case REQUIRE_APPROVAL:
                switch (approval) {
                    case ApprovalDesk.Held held:
                        return errorResult(HELD_MESSAGE.formatted(ref));
                    case ApprovalDesk.Rejected rejected:
                        return errorResult(REJECTED_MESSAGE.formatted(ref));
                    case ApprovalDesk.Full full:
                        return errorResult(FULL_MESSAGE.formatted(ref));
                    case ApprovalDesk.Approved approved:
                        break;
                }
                break;
            case ALLOW:
                break;
            default:
                throw new IllegalStateException("unhandled decision " + evaluation.decision());
        }

        // 5. Forward the checked copy, then record how it ended. An McpError is the upstream's
        //    own error answer; any other exception (a timeout, a lost connection) means no answer
        //    came, so whether the call ran is unknown.
        long started = System.nanoTime();
        ResultOutcome outcome = ResultOutcome.UNKNOWN;
        try {
            CallToolResult result = upstreams.call(route.serverId(), route.upstreamName(), call.arguments());
            outcome = Boolean.TRUE.equals(result.isError()) ? ResultOutcome.ERROR : ResultOutcome.OK;
            return result;
        } catch (McpError e) {
            if (e.getJsonRpcError() != null) {
                outcome = ResultOutcome.ERROR;
            }
            throw e;
        } finally {
            audit.result(decisionRecord, outcome, (System.nanoTime() - started) / 1_000_000);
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
