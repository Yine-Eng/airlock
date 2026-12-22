package io.github.yineeng.airlock.proxy.cli;

import picocli.CommandLine;
import picocli.CommandLine.Command;

/** Entry point for the {@code airlock} command line. */
@Command(name = "airlock",
        mixinStandardHelpOptions = true,
        version = "airlock 0.1.0-SNAPSHOT",
        description = "A guardrail proxy for AI agent tool calls over MCP.",
        subcommands = {ServeCommand.class, LockCommand.class, CommandLine.HelpCommand.class})
public final class AirlockCli {

    public static void main(String[] args) {
        int exitCode = new CommandLine(new AirlockCli()).execute(args);
        // SDK and Reactor threads are not all daemons, so exit explicitly.
        System.exit(exitCode);
    }
}
