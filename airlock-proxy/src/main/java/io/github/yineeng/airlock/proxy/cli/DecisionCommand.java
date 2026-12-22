package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.approval.ApprovalDecision;
import io.github.yineeng.airlock.core.approval.ApprovalFolder;
import io.github.yineeng.airlock.core.approval.ApprovalSettings;
import io.github.yineeng.airlock.core.approval.HeldCall;
import java.io.IOException;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

/** {@code airlock approve} and {@code airlock reject}: a person's decision on one held call. */
abstract class DecisionCommand extends ApprovalCommand {

    @Parameters(index = "0", paramLabel = "REF", description = "The call's reference, e.g. 3f9c2a71b04e.")
    String ref;

    @Option(names = "--by", paramLabel = "NAME",
            description = "Who decides, for the audit log (default: your user name).")
    String by;

    DecisionCommand(CliIo io) {
        super(io);
    }

    /** Who decides: {@code --by}, or the user name. Checked before anything is shown or asked. */
    String decidedBy() {
        String name = by != null ? by : io.userName();
        try {
            return ApprovalFolder.requireName(name);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException((by != null ? "--by" : "your user name") + " cannot be used as the"
                    + " decider's name: it must be 1 to 128 printable characters ('" + name + "'); give one with --by",
                    e);
        }
    }

    /** {@code airlock approve}: show the call, have the person type its reference back, approve it. */
    @Command(name = "approve", mixinStandardHelpOptions = true,
            description = "Approve a held call once. Needs a person at an interactive terminal.")
    static final class Approve extends DecisionCommand {

        Approve(CliIo io) {
            super(io);
        }

        @Override
        int run(ApprovalFolder folder, ApprovalSettings settings) throws IOException {
            String decidedBy = decidedBy();
            HeldCall call = folder.waiting(ref);
            Terminal terminal = io.terminal();
            if (terminal == null) {
                io.err().println("airlock: approving needs a person at an interactive terminal; nothing was approved");
                return 1;
            }
            io.out().println("airlock: this call is waiting for approval:");
            show(io.out(), call);
            io.out().flush();
            String typed = terminal.readLine(
                    "Type the reference " + ref + " to approve exactly this call, or anything else to cancel: ");
            if (typed == null || !typed.strip().equals(ref)) {
                io.err().println("airlock: nothing was approved: the reference was not typed back");
                return 1;
            }
            folder.decide(call, ApprovalDecision.Verdict.APPROVE, decidedBy);
            io.out().printf("airlock: approved %s as \"%s\". The agent's next call with exactly these arguments"
                    + " goes through once, if it is made within %s.%n",
                    ref, decidedBy, ApprovalSettings.text(settings.approvalTtl()));
            return 0;
        }
    }

    /** {@code airlock reject}: reject a held call. Saying no needs no confirmation. */
    @Command(name = "reject", mixinStandardHelpOptions = true, description = "Reject a held call.")
    static final class Reject extends DecisionCommand {

        Reject(CliIo io) {
            super(io);
        }

        @Override
        int run(ApprovalFolder folder, ApprovalSettings settings) throws IOException {
            String decidedBy = decidedBy();
            HeldCall call = folder.waiting(ref);
            io.out().println("airlock: rejecting this call:");
            show(io.out(), call);
            folder.decide(call, ApprovalDecision.Verdict.REJECT, decidedBy);
            io.out().printf("airlock: rejected %s as \"%s\". The agent's calls with exactly these arguments are"
                    + " refused until %s.%n", ref, decidedBy, seconds(call.expiresAt()));
            return 0;
        }
    }
}
