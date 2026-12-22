package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.approval.ApprovalFolder;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.approval.HeldCall;
import java.io.IOException;
import picocli.CommandLine.Command;

/** {@code airlock pending}: list the calls waiting for a person to approve or reject them. */
@Command(name = "pending", mixinStandardHelpOptions = true,
        description = "List the calls waiting for a person to approve or reject them.")
final class PendingCommand extends ApprovalCommand {

    PendingCommand(CliIo io) {
        super(io);
    }

    @Override
    int run(ApprovalFolder folder, ApprovalSettings settings) throws IOException {
        ApprovalFolder.Listing listing = folder.pending();
        // A request file that cannot be read may have been tampered with: say so, but list the rest.
        listing.problems().forEach(problem -> io.err().println("airlock: skipping " + problem));
        if (listing.waiting().isEmpty()) {
            io.out().println("airlock: no calls are waiting for a decision");
            return 0;
        }
        int count = listing.waiting().size();
        io.out().printf("airlock: %d call%s waiting for a decision%n", count, count == 1 ? " is" : "s are");
        for (HeldCall call : listing.waiting()) {
            io.out().println();
            show(io.out(), call);
        }
        io.out().println();
        io.out().println("Approve one with: airlock approve --config " + config + " <ref>");
        io.out().println("Reject one with:  airlock reject --config " + config + " <ref>");
        return 0;
    }
}
