package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.policy.PolicyException;
import io.github.yineeng.airlock.proxy.AirlockConfig;
import io.github.yineeng.airlock.proxy.AirlockProxy;
import io.github.yineeng.airlock.proxy.AuditSink;
import io.github.yineeng.airlock.proxy.AuditTrail;
import io.github.yineeng.airlock.proxy.ConfigLoader;
import io.github.yineeng.airlock.proxy.EofSignalingInputStream;
import io.github.yineeng.airlock.proxy.Guardrails;
import io.github.yineeng.airlock.proxy.UpstreamConnections;
import io.github.yineeng.airlock.proxy.UpstreamException;
import io.modelcontextprotocol.server.McpSyncServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.EnumSet;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/** {@code airlock serve}: run the proxy over stdio until the client disconnects. */
@Command(name = "serve", mixinStandardHelpOptions = true,
        description = "Serve MCP over stdio, proxying calls to the configured upstream servers.")
final class ServeCommand implements Callable<Integer> {

    @Option(names = "--config", required = true, description = "Path to airlock.yaml.")
    Path config;

    @Option(names = "--upstream-timeout", defaultValue = "PT30S",
            description = "Timeout for upstream startup and each upstream request (ISO-8601, default ${DEFAULT-VALUE}).")
    Duration upstreamTimeout;

    @Override
    public Integer call() throws InterruptedException {
        // The config is read once: the bytes parsed are the bytes the start record fingerprints.
        ConfigLoader.Loaded loaded;
        try {
            loaded = ConfigLoader.read(config);
        } catch (ConfigLoader.ConfigException e) {
            System.err.println("airlock: invalid config: " + e.getMessage());
            return 2;
        }
        AirlockConfig cfg = loaded.config();

        // Read the policy and lockfile before launching anything, so a broken file fails fast.
        Guardrails guardrails;
        try {
            guardrails = GuardrailFiles.guardrails(cfg.policyFile(), ConfigLoader.lockfileFor(config), config);
        } catch (GuardrailFiles.Problem | ConfigLoader.ConfigException e) {
            System.err.println("airlock: " + e.getMessage());
            return 2;
        }

        ApprovalDesk approvals;
        Path approvalsFolder = ConfigLoader.approvalsFor(config);
        try {
            approvals = ApprovalDesk.open(approvalsFolder, cfg.approvalSettings(),
                    warning -> System.err.println("airlock: " + warning));
        } catch (IOException e) {
            System.err.println("airlock: cannot open the approvals folder " + approvalsFolder + ": " + e);
            return 2;
        }

        // The audit log is opened by AirlockProxy.start, after the startup checks and before any
        // call is served.
        AuditTrail audit = AuditTrail.of(ConfigLoader.auditFor(config), loaded.file(), guardrails, approvals,
                writable(config, guardrails));

        // stdout carries the JSON-RPC stream. Keep a handle to it for the transport and send
        // everything else that might print to stdout to stderr instead.
        PrintStream rpcOut = System.out;
        System.setOut(System.err);
        CountDownLatch stdinClosed = new CountDownLatch(1);
        InputStream rpcIn = new EofSignalingInputStream(System.in, stdinClosed);

        UpstreamConnections connected;
        try {
            connected = UpstreamConnections.connect(cfg.upstreams(), upstreamTimeout);
        } catch (UpstreamException e) {
            System.err.println("airlock: " + e.getMessage());
            return 1;
        }

        try (UpstreamConnections upstreams = connected) {
            // Killed or interrupted: record the stop while the upstreams can still answer calls that
            // are running, then close them.
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                audit.stop();
                upstreams.close();
            }, "airlock-shutdown"));
            McpSyncServer server;
            try {
                server = AirlockProxy.start(upstreams, guardrails, approvals, audit, rpcIn, rpcOut);
            } catch (PolicyException e) {
                // The policy does not fit the approved tools. Closing the upstreams stops them.
                System.err.println("airlock: " + e.getMessage());
                return 2;
            } catch (UpstreamException e) {
                // An upstream started but could not list its tools.
                System.err.println("airlock: " + e.getMessage());
                return 1;
            } catch (AuditSink.NotRecorded e) {
                // Nothing is served without an audit log.
                System.err.println("airlock: cannot write the audit log: " + LogText.oneLine(e.getMessage()));
                return 1;
            }
            System.err.printf("airlock: serving %d upstream(s) over stdio%n", cfg.upstreams().size());
            stdinClosed.await();
            // Take no new calls, give running ones a moment, record the rest as unknown, then stop.
            audit.stop();
            server.closeGracefully();
        }
        return 0;
    }

    /** Which guardrail files airlock's own user could change, as the start record notes. */
    private static Set<Guardrail> writable(Path config, Guardrails guardrails) {
        Set<Guardrail> writable = EnumSet.noneOf(Guardrail.class);
        if (Files.isWritable(config)) {
            writable.add(Guardrail.CONFIG);
        }
        if (Files.isWritable(guardrails.policyFile())) {
            writable.add(Guardrail.POLICY);
        }
        if (Files.isWritable(guardrails.lockfileFile())) {
            writable.add(Guardrail.LOCKFILE);
        }
        return writable;
    }
}
