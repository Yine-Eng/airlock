package io.github.yineeng.airlock.proxy.cli;

import java.io.PrintStream;
import java.time.Clock;
import java.util.Objects;

/**
 * What the approval commands read from and write to: the real ones when airlock runs, stand-ins in
 * tests.
 *
 * @param terminal where a person confirms an approval, or null if there is none
 * @param out where results go
 * @param err where problems go
 * @param clock the time decisions are dated with
 * @param userName who decides when {@code --by} is not given, or null if unknown
 */
public record CliIo(Terminal terminal, PrintStream out, PrintStream err, Clock clock, String userName) {

    public CliIo {
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(err, "err");
        Objects.requireNonNull(clock, "clock");
    }

    /** This process's terminal, standard streams, the system clock and the operating system user. */
    public static CliIo system() {
        return new CliIo(Terminal.system(), System.out, System.err, Clock.systemUTC(), System.getProperty("user.name"));
    }
}
