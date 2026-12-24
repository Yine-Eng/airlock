package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.approval.ApprovalDesk;
import io.github.yineeng.airlock.core.audit.AuditLog;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.io.NewFiles;
import io.github.yineeng.airlock.core.permission.Finding;
import io.github.yineeng.airlock.core.permission.ItemKind;
import io.github.yineeng.airlock.core.permission.Who;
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
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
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
        PermissionChecks permissions = PermissionChecks.forThisMachine();
        // The config names the programs airlock runs: nobody else may be able to change it, and
        // that is settled before a word of it is read.
        Finding configFound = permissions.check(config, ItemKind.FILE, Optional.empty());
        if (configFound.refused()) {
            return 2;
        }

        // The config is read once: the bytes parsed are the bytes the start record fingerprints.
        ConfigLoader.Loaded loaded;
        Path lockfile;
        try {
            loaded = ConfigLoader.read(config);
            lockfile = ConfigLoader.lockfileFor(config);
        } catch (ConfigLoader.ConfigException e) {
            System.err.println("airlock: invalid config: " + e.getMessage());
            return 2;
        }
        AirlockConfig cfg = loaded.config();
        Path approvalsFolder = ConfigLoader.approvalsFor(config);
        Path requestsFolder = ApprovalDesk.requestsIn(approvalsFolder);
        Path decisionsFolder = ApprovalDesk.decisionsIn(approvalsFolder);
        Path auditFolder = ConfigLoader.auditFor(config);

        // Everything else, before anything is read, created or started. A folder that does not
        // exist yet is checked through the folder it would be created in.
        Optional<Who> configOwner = configFound.owner();
        Finding policyFound = permissions.check(cfg.policyFile(), ItemKind.FILE, configOwner);
        Finding lockfileFound = permissions.check(lockfile, ItemKind.FILE, configOwner);
        Finding requestsFound = permissions.check(requestsFolder, ItemKind.FOLDER, configOwner);
        Finding decisionsFound = permissions.check(decisionsFolder, ItemKind.FOLDER, configOwner);
        Finding auditFound = permissions.check(auditFolder, ItemKind.FOLDER, configOwner);
        if (PermissionChecks.anyRefused(policyFound, lockfileFound, requestsFound, decisionsFound, auditFound)) {
            return 2;
        }

        // Read the policy and lockfile before launching anything, so a broken file fails fast.
        Guardrails guardrails;
        try {
            guardrails = GuardrailFiles.guardrails(cfg.policyFile(), lockfile, config);
        } catch (GuardrailFiles.Problem e) {
            System.err.println("airlock: " + e.getMessage());
            return 2;
        }

        ApprovalDesk approvals;
        try {
            approvals = ApprovalDesk.open(approvalsFolder, cfg.approvalSettings(),
                    permissions.othersCanChange(configOwner), warning -> System.err.println("airlock: " + warning));
        } catch (IOException e) {
            System.err.println("airlock: cannot open the approvals folder " + approvalsFolder + ": " + e);
            return 2;
        }
        try {
            NewFiles.createFolders(auditFolder);
        } catch (FileAlreadyExistsException e) {
            System.err.println("airlock: cannot create the audit folder " + auditFolder + ": something that is not a folder is in the way");
            return 1;
        } catch (IOException e) {
            System.err.println("airlock: cannot create the audit folder " + auditFolder + ": " + e);
            return 1;
        }

        // Then what was just created, or was created by someone else in the meantime, and the
        // audit files an earlier airlock left: they are written to, not replaced, so they keep
        // whatever permissions they have.
        requestsFound = permissions.checkCreated(requestsFolder, configOwner);
        decisionsFound = permissions.checkCreated(decisionsFolder, configOwner);
        auditFound = permissions.checkCreated(auditFolder, configOwner);
        Finding[] auditFiles = {
            permissions.checkIfThere(auditFolder.resolve(AuditLog.FILE_NAME), configOwner),
            permissions.checkIfThere(auditFolder.resolve(AuditLog.LOCK_NAME), configOwner),
        };
        if (PermissionChecks.anyRefused(requestsFound, decisionsFound, auditFound)
                || PermissionChecks.anyRefused(auditFiles)) {
            return 2;
        }
        PermissionChecks.Serve found = new PermissionChecks.Serve(configFound, policyFound, lockfileFound,
                requestsFound, decisionsFound, auditFound);
        found.lines().forEach(System.err::println);

        // The audit log is opened by AirlockProxy.start, after the startup checks and before any
        // call is served.
        AuditTrail audit = AuditTrail.of(auditFolder, loaded.file(), guardrails, approvals, found.writable());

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
}
