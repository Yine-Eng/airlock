package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.proxy.log.ThrowableText;
import java.io.PrintStream;
import java.io.PrintWriter;
import picocli.CommandLine;
import picocli.CommandLine.Command;

/**
 * Entry point for the {@code airlock} command line.
 *
 * <p>Every command reports its expected problems itself, on one escaped line. Anything else that
 * goes wrong is caught here and printed the same safe way: a command that fails unexpectedly, a
 * thread that dies, and a bad command-line argument. Text from outside, such as an upstream's error
 * message, can then never start a line of its own in airlock's log.
 */
@Command(name = "airlock",
        mixinStandardHelpOptions = true,
        version = "airlock 0.1.0-SNAPSHOT",
        description = "A guardrail proxy for AI agent tool calls over MCP.",
        subcommands = {ServeCommand.class, LockCommand.class, PendingCommand.class, DecisionCommand.Approve.class,
            DecisionCommand.Reject.class, VerifyCommand.class, CommandLine.HelpCommand.class})
public final class AirlockCli {

    public static void main(String[] args) {
        int exitCode = run(args, CliIo.system());
        // SDK and Reactor threads are not all daemons, so exit explicitly.
        System.exit(exitCode);
    }

    /**
     * Runs one command and returns its exit code. First makes airlock's handler the one for every
     * thread in the process that dies of an exception nothing caught.
     */
    static int run(String[] args, CliIo io) {
        Thread.setDefaultUncaughtExceptionHandler(uncaughtExceptionHandler(io.err()));
        return commandLine(io).execute(args);
    }

    /** Reports a thread that died: one escaped line naming it, then the exception indented. Never throws. */
    static Thread.UncaughtExceptionHandler uncaughtExceptionHandler(PrintStream err) {
        return (thread, e) -> {
            try {
                err.println(ThrowableText.report("airlock: uncaught exception in thread " + thread.getName(), e));
            } catch (RuntimeException ignored) {
                // stderr itself failed. There is nowhere left to report it.
            }
        };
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
                if (type == VerifyCommand.class) {
                    return type.cast(new VerifyCommand(io));
                }
                if (type == DecisionCommand.Reject.class) {
                    return type.cast(new DecisionCommand.Reject(io));
                }
                return defaults.create(type);
            }
        });
        cli.setOut(new PrintWriter(io.out(), true));
        cli.setErr(new PrintWriter(io.err(), true));
        // picocli would print the stack trace as it is, line breaks in its messages included.
        cli.setExecutionExceptionHandler((e, command, parseResult) -> {
            PrintWriter err = cli.getErr();
            err.println(ThrowableText.report("airlock: unexpected error", e));
            err.flush();
            return 1;
        });
        // As picocli's own handler, except that the message, which repeats what was typed, is escaped.
        cli.setParameterExceptionHandler((e, args) -> {
            CommandLine command = e.getCommandLine();
            PrintWriter err = cli.getErr();
            err.println("airlock: " + LogText.oneLine(e.getMessage()));
            if (!CommandLine.UnmatchedArgumentException.printSuggestions(e, err)) {
                command.usage(err);
            }
            err.flush();
            return command.getCommandSpec().exitCodeOnInvalidInput();
        });
        return cli;
    }
}
