package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.approval.ApprovalFolder;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.approval.HeldCall;
import io.github.yineeng.airlock.proxy.AirlockConfig;
import io.github.yineeng.airlock.proxy.ConfigLoader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.concurrent.Callable;
import picocli.CommandLine.Option;

/**
 * What {@code airlock pending}, {@code approve} and {@code reject} share: the approvals folder of
 * a config, and how problems end the command. Exit codes: 0 done, 1 refused (nothing written),
 * 2 bad input.
 */
abstract class ApprovalCommand implements Callable<Integer> {

    @Option(names = "--config", required = true, description = "Path to airlock.yaml.")
    Path config;

    final CliIo io;

    ApprovalCommand(CliIo io) {
        this.io = Objects.requireNonNull(io, "io");
    }

    @Override
    public final Integer call() {
        AirlockConfig cfg;
        ApprovalFolder folder;
        try {
            cfg = ConfigLoader.load(config);
            folder = new ApprovalFolder(ConfigLoader.approvalsFor(config), io.clock());
        } catch (ConfigLoader.ConfigException e) {
            io.err().println("airlock: invalid config: " + e.getMessage());
            return 2;
        }
        try {
            return run(folder, cfg.approvalSettings());
        } catch (IllegalArgumentException e) {
            io.err().println("airlock: " + e.getMessage());
            return 2;
        } catch (ApprovalFolder.Refusal e) {
            io.err().println("airlock: " + e.getMessage());
            return 1;
        } catch (IOException e) {
            io.err().println("airlock: cannot use the approvals folder: " + e);
            return 1;
        }
    }

    abstract int run(ApprovalFolder folder, ApprovalSettings settings) throws IOException;

    /**
     * A held call as a person reads it before deciding. Every part that came from the agent is
     * printed escaped (see {@link HeldCall#argumentsForDisplay}), so it cannot disguise itself.
     */
    static void show(PrintStream out, HeldCall call) {
        out.println("  ref:       " + call.ref());
        out.println("  tool:      " + call.toolForDisplay());
        out.println("  held:      " + seconds(call.requestedAt()) + " (expires " + seconds(call.expiresAt()) + ")");
        out.println("  airlock:   " + call.instance());
        if (call.replaces() != null) {
            out.println("  replaces:  " + call.replaces() + " (its decision can no longer count)");
        }
        out.println("  arguments:");
        for (String line : call.argumentsForDisplay(true).split("\n")) {
            out.println("    " + line);
        }
    }

    static String seconds(Instant instant) {
        return instant.truncatedTo(ChronoUnit.SECONDS).toString();
    }
}
