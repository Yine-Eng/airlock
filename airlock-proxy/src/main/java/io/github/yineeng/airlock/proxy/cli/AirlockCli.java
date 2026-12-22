package io.github.yineeng.airlock.proxy.cli;

import java.io.PrintWriter;
import picocli.CommandLine;
import picocli.CommandLine.Command;

/** Entry point for the {@code airlock} command line. */
@Command(name = "airlock",
        mixinStandardHelpOptions = true,
        version = "airlock 0.1.0-SNAPSHOT",
        description = "A guardrail proxy for AI agent tool calls over MCP.",
        subcommands = {ServeCommand.class, LockCommand.class, PendingCommand.class, DecisionCommand.Approve.class,
            DecisionCommand.Reject.class, CommandLine.HelpCommand.class})
public final class AirlockCli {

    public static void main(String[] args) {
        int exitCode = commandLine(CliIo.system()).execute(args);
        // SDK and Reactor threads are not all daemons, so exit explicitly.
        System.exit(exitCode);
    }

    /** The command line, with the approval commands using the given terminal, streams and clock. */
    public static CommandLine commandLine(CliIo io) {
        CommandLine.IFactory defaults = CommandLine.defaultFactory();
        CommandLine cli = new CommandLine(new AirlockCli(), new CommandLine.IFactory() {
            @Override
            public <K> K create(Class<K> type) throws Exception {
                if (type == PendingCommand.class) {
                    return type.cast(new PendingCommand(io));
                }
                if (type == DecisionCommand.Approve.class) {
                    return type.cast(new DecisionCommand.Approve(io));
                }
                if (type == DecisionCommand.Reject.class) {
                    return type.cast(new DecisionCommand.Reject(io));
                }
                return defaults.create(type);
            }
        });
        cli.setOut(new PrintWriter(io.out(), true));
        cli.setErr(new PrintWriter(io.err(), true));
        return cli;
    }
}
