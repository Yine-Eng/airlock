package io.github.yineeng.airlock.proxy.cli;

import java.io.Console;

/** Where a person types a confirmation. */
@FunctionalInterface
public interface Terminal {

    /** Shows the prompt and reads one line, or returns null at the end of input. */
    String readLine(String prompt);

    /**
     * This process's terminal, or null when it has none: when input or output is redirected, as
     * when a program runs the command for someone. Requiring a terminal is a speed bump against an
     * agent approving its own calls, not a lock; the lock is that airlock's user cannot write the
     * decisions folder.
     */
    static Terminal system() {
        Console console = System.console();
        if (console == null || !isTerminal(console)) {
            return null;
        }
        return prompt -> console.readLine("%s", prompt);
    }

    /**
     * Up to Java 21, {@link System#console()} is null unless input and output are both a terminal.
     * Later versions may return a console anyway, and say whether it is one with
     * {@code isTerminal()}, which this code must call by name to keep compiling on Java 21.
     */
    private static boolean isTerminal(Console console) {
        try {
            return (Boolean) Console.class.getMethod("isTerminal").invoke(console);
        } catch (NoSuchMethodException e) {
            return true;
        } catch (ReflectiveOperationException e) {
            return false;
        }
    }
}
