package io.github.yineeng.airlock.proxy.cli;

import io.github.yineeng.airlock.core.audit.AuditHead;
import io.github.yineeng.airlock.core.audit.AuditLog;
import io.github.yineeng.airlock.core.audit.AuditReport;
import io.github.yineeng.airlock.core.audit.AuditVerifier;
import io.github.yineeng.airlock.core.io.LogText;
import io.github.yineeng.airlock.proxy.ConfigLoader;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.Callable;
import picocli.CommandLine.ArgGroup;
import picocli.CommandLine.Command;
import picocli.CommandLine.ITypeConverter;
import picocli.CommandLine.Option;

/**
 * {@code airlock verify}: check the audit log. It only reads: it creates and changes no file, so it
 * works for a user who may only read the audit folder, and while airlock is writing to the log.
 *
 * <p>Exit codes: 0 the log is intact; 1 it is damaged (or does not hold the expected head); 2 it
 * could not be checked in full: it is missing or unreadable, has no records, ends in a half-written
 * line, or has records of a newer format.
 */
@Command(name = "verify", mixinStandardHelpOptions = true,
        description = "Check that the audit log is intact: no record changed, removed, added or moved.",
        exitCodeListHeading = "%nExit codes:%n",
        exitCodeList = {
            "0:the log is intact",
            "1:the log is damaged, or does not hold the expected head",
            "2:the log could not be checked in full"})
final class VerifyCommand implements Callable<Integer> {

    /** How many open runs and open calls are listed; the rest are only counted. */
    static final int LISTED = 3;

    static final class Where {
        @Option(names = "--config", required = true,
                description = "Path to airlock.yaml; the log is in the audit folder next to it.")
        Path config;

        @Option(names = "--folder", required = true,
                description = "The audit folder itself, e.g. a copy taken from a Docker volume.")
        Path folder;
    }

    @ArgGroup(exclusive = true, multiplicity = "1")
    Where where;

    @Option(names = "--expect-head", converter = HeadConverter.class, paramLabel = "SEQ:SHA256",
            description = "A head printed earlier by airlock or by verify. The log must still hold it, unchanged:"
                    + " without one, a log cut at the end or rewritten in full looks intact.")
    AuditHead expectHead;

    private final CliIo io;

    VerifyCommand(CliIo io) {
        this.io = io;
    }

    static final class HeadConverter implements ITypeConverter<AuditHead> {
        @Override
        public AuditHead convert(String value) {
            return AuditHead.parse(value);
        }
    }

    @Override
    public Integer call() {
        Path folder = where.folder != null ? where.folder : ConfigLoader.auditFor(where.config);
        Path file = folder.resolve(AuditLog.FILE_NAME);
        AuditReport report;
        try {
            report = AuditVerifier.verify(folder, expectHead);
        } catch (NoSuchFileException e) {
            io.err().println("airlock: there is no audit log at " + file);
            return 2;
        } catch (IOException e) {
            io.err().println("airlock: cannot read the audit log " + file + ": "
                    + LogText.oneLine(String.valueOf(e.getMessage())));
            return 2;
        }
        PrintStream out = io.out();
        String counts = counts(report);
        switch (report.outcome()) {
            case INTACT -> out.println("airlock: the audit log " + file + " is intact: " + counts);
            case DAMAGED -> out.println("airlock: the audit log " + file + " is DAMAGED: " + report.problem());
            case UNFINISHED -> out.println("airlock: the audit log " + file + " could not be checked in full: "
                    + report.problem() + ". Starting airlock seals that line; then check again. Checked so far: "
                    + counts);
            case UNSUPPORTED -> out.println("airlock: the audit log " + file + " could not be checked in full: "
                    + report.problem() + ". Check it with a newer airlock. Checked: " + counts);
            case NO_RECORDS -> out.println("airlock: the audit log " + file + " has no records, so there is"
                    + " nothing to check");
        }
        if (report.outcome() != AuditReport.Outcome.DAMAGED && report.head() != null) {
            out.println("airlock: head " + report.head() + (expectHead == null
                    ? " (save it; pass it as --expect-head next time to find a log cut at the end or rewritten)"
                    : " (holds the expected head " + expectHead.seq() + ")"));
        }
        printOpen(out, report);
        return switch (report.outcome()) {
            case INTACT -> 0;
            case DAMAGED -> 1;
            case UNFINISHED, UNSUPPORTED, NO_RECORDS -> 2;
        };
    }

    private static String counts(AuditReport report) {
        return report.records() + plural(report.records(), " record") + ", "
                + report.starts() + plural(report.starts(), " start") + ", "
                + report.stops() + plural(report.stops(), " stop")
                + (report.sealed() == 0 ? "" : ", " + report.sealed() + plural(report.sealed(), " sealed half-written line"));
    }

    /**
     * Runs with no stop record and calls with no result are not damage, and there can be many: on
     * Windows, a client usually ends airlock by killing it. So each kind is counted, and only the
     * most recent few are listed.
     */
    private static void printOpen(PrintStream out, AuditReport report) {
        List<AuditReport.OpenRun> runs = report.openRuns();
        if (!runs.isEmpty()) {
            out.println("airlock: note: " + runs.size() + plural(runs.size(), " airlock run") + " ha"
                    + (runs.size() == 1 ? "s" : "ve") + " no stop record: still running, or killed or crashed"
                    + " (usual when a client ends airlock by killing it)" + latest(runs.size()));
            last(runs).forEach(run -> out.println("  airlock " + run.instance() + ", started in record "
                    + run.startSeq()));
        }
        List<AuditReport.OpenCall> calls = report.openCalls();
        if (!calls.isEmpty()) {
            out.println("airlock: note: " + calls.size() + plural(calls.size(), " forwarded call") + " ha"
                    + (calls.size() == 1 ? "s" : "ve") + " no result record" + latest(calls.size()));
            last(calls).forEach(call -> out.println("  decided in record " + call.decisionSeq() + ": ref "
                    + call.ref() + ", tool " + call.tool() + (call.runStopped()
                            ? " (its airlock stopped without recording a result)"
                            : " (airlock " + call.instance() + " may still be running it)")));
        }
    }

    private static String latest(int count) {
        return count <= LISTED ? ":" : "; the latest " + LISTED + ":";
    }

    private static <T> List<T> last(List<T> items) {
        return items.subList(Math.max(0, items.size() - LISTED), items.size());
    }

    private static String plural(long count, String noun) {
        return count == 1 ? noun : noun + "s";
    }
}
