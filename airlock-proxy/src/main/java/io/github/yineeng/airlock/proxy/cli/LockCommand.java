package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.core.lock.LockfileException;
import io.github.yineeng.airlock.core.lock.ToolLockfile;
import io.github.yineeng.airlock.core.permission.Finding;
import io.github.yineeng.airlock.core.permission.ItemKind;
import io.github.yineeng.airlock.core.policy.PolicyException;
import io.github.yineeng.airlock.core.policy.PolicyToolCheck;
import io.github.yineeng.airlock.proxy.AirlockConfig;
import io.github.yineeng.airlock.proxy.ConfigLoader;
import io.github.yineeng.airlock.proxy.UpstreamConnections;
import io.github.yineeng.airlock.proxy.UpstreamException;
import io.github.yineeng.airlock.proxy.UpstreamTools;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

/**
 * {@code airlock lock}: ask every upstream for its tools and write the lockfile that approves
 * them, after showing what changed. A person reviews the result before committing it.
 */
@Command(name = "lock", mixinStandardHelpOptions = true,
        description = "Fetch the upstream tools and write the lockfile that approves their definitions.")
final class LockCommand implements Callable<Integer> {

    @Option(names = "--config", required = true, description = "Path to airlock.yaml.")
    Path config;

    @Option(names = "--upstream-timeout", defaultValue = "PT30S",
            description = "Timeout for upstream startup and each upstream request (ISO-8601, default ${DEFAULT-VALUE}).")
    Duration upstreamTimeout;

    @Override
    public Integer call() {
        PrintStream out = System.out;
        PermissionChecks permissions = PermissionChecks.forThisMachine();
        // As in 'serve': the config names the programs airlock runs, so it is checked before it is read.
        Finding configFound = permissions.check(config, ItemKind.FILE, Optional.empty());
        if (configFound.refused()) {
            return 2;
        }
        AirlockConfig cfg;
        Path lockPath;
        try {
            cfg = ConfigLoader.load(config);
            lockPath = ConfigLoader.lockfileFor(config);
        } catch (ConfigLoader.ConfigException e) {
            System.err.println("airlock: invalid config: " + e.getMessage());
            return 2;
        }
        // The policy, and the lockfile or, before the first lock, the folder it will be written to:
        // all before any upstream starts.
        Finding policyFound = permissions.check(cfg.policyFile(), ItemKind.FILE, configFound.owner());
        Finding lockfileFound = permissions.check(lockPath, ItemKind.FILE, configFound.owner());
        if (PermissionChecks.anyRefused(policyFound, lockfileFound)) {
            return 2;
        }
        GuardrailFiles.LoadedPolicy policy;
        try {
            policy = GuardrailFiles.policy(cfg.policyFile());
        } catch (GuardrailFiles.Problem e) {
            System.err.println("airlock: " + e.getMessage());
            return 2;
        }

        UpstreamConnections connected;
        try {
            connected = UpstreamConnections.connect(cfg.upstreams(), upstreamTimeout);
        } catch (UpstreamException e) {
            System.err.println("airlock: " + e.getMessage());
            return 1;
        }

        try (UpstreamConnections upstreams = connected) {
            Map<String, Map<String, Object>> definitions =
                    UpstreamTools.definitions(UpstreamTools.expose(upstreams.listTools()));
            ToolLockfile next = ToolLockfile.of(definitions);

            // Approving tools the policy cannot work with would only move the failure to the next
            // 'airlock serve'. Report it now, while the person is looking.
            PolicyToolCheck.check(policy.policy(), next.inputSchemas(), cfg.policyFile().toString());

            ToolLockfile previous = previous(lockPath);
            ToolLockfile.Comparison changes = previous == null
                    ? ToolLockfile.of(Map.of()).compare(definitions)
                    : previous.compare(definitions);
            if (previous != null && changes.unchanged()) {
                out.printf("airlock: %s is up to date (%d tools)%n", lockPath, next.tools().size());
                return 0;
            }
            // Names of tools no longer offered come from the old lockfile, which is not checked for them.
            changes.added().forEach(name -> out.println("  + " + LogText.oneLine(name) + "  (new)"));
            changes.changed().forEach(name -> out.println("  ~ " + LogText.oneLine(name) + "  (definition changed)"));
            changes.missing().forEach(name -> out.println("  - " + LogText.oneLine(name) + "  (no longer offered)"));
            next.write(lockPath);
            out.printf("airlock: wrote %s (%d tools). Review the change before committing it, e.g. with git diff.%n",
                    lockPath, next.tools().size());
            return 0;
        } catch (LockfileException | PolicyException e) {
            System.err.println("airlock: " + e.getMessage());
            System.err.println("airlock: the lockfile was not written");
            return 2;
        } catch (UpstreamException e) {
            System.err.println("airlock: " + e.getMessage());
            System.err.println("airlock: the lockfile was not written");
            return 1;
        } catch (IOException e) {
            System.err.println("airlock: cannot write " + lockPath + ": " + e.getMessage());
            return 1;
        }
    }

    /** The current lockfile, or null if there is none or it cannot be read (it is then replaced). */
    private static ToolLockfile previous(Path lockPath) {
        if (!Files.exists(lockPath)) {
            return null;
        }
        try {
            return ToolLockfile.read(lockPath);
        } catch (LockfileException e) {
            System.err.println("airlock: replacing " + lockPath + ", which cannot be used: " + e.getMessage());
            return null;
        }
    }
}
