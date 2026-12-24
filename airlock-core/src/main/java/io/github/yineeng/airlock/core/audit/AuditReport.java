package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * What {@link AuditVerifier} found in an audit log. Every text in it is safe to print on one line.
 *
 * @param outcome the verdict
 * @param problem what is wrong, for any outcome but {@link Outcome#INTACT}; else null. Only the first
 *     break is reported, since nothing after it can be trusted.
 * @param records how many records of the chain were checked
 * @param starts how many start records were among them
 * @param stops how many stop records
 * @param sealed how many half-written lines were sealed by torn records
 * @param head the last record checked, or null if there was none
 * @param openCalls forwarded calls with no result record, oldest first: not damage
 * @param openRuns airlock runs with no stop record, oldest first: not damage
 */
public record AuditReport(Outcome outcome, String problem, long records, long starts, long stops, long sealed,
        AuditHead head, List<OpenCall> openCalls, List<OpenRun> openRuns) {

    /** The verdict on a log. */
    public enum Outcome {
        /** Every line was checked and the chain is whole. */
        INTACT,
        /** A line was changed, removed, added or moved, or is not a record: tampering or corruption. */
        DAMAGED,
        /**
         * The chain is whole, but the file ends in a line with no line break and no torn record to
         * seal it: a writer may have stopped mid-write. Not proof of tampering, but not intact either.
         */
        UNFINISHED,
        /**
         * The chain is whole to the end, but from a record of a format version this airlock cannot
         * read on, what the records say was not checked.
         */
        UNSUPPORTED,
        /** The log has no records at all: nothing to check. */
        NO_RECORDS
    }

    /**
     * A forwarded call with no result record.
     *
     * @param decisionSeq the seq of the decision that let it through
     * @param runStopped whether its airlock stopped cleanly since; if not, the call may still be running
     */
    public record OpenCall(long decisionSeq, String ref, String tool, String instance, boolean runStopped) {

        public OpenCall {
            ref = LogText.oneLine(ref);
            tool = LogText.oneLine(tool);
            instance = LogText.oneLine(instance);
        }

        /** The call as one sentence. */
        public String note() {
            return runStopped
                    ? "the call decided in record " + decisionSeq + " (ref " + ref + ", tool " + tool
                            + ") was forwarded but has no result record"
                    : "the call decided in record " + decisionSeq + " (ref " + ref + ", tool " + tool
                            + ") has no result yet: it may still be running, or airlock " + instance
                            + " stopped without a stop record";
        }
    }

    /**
     * An airlock run with no stop record: still running, or killed or crashed.
     *
     * @param startSeq the seq of its start record
     */
    public record OpenRun(String instance, long startSeq) {

        public OpenRun {
            instance = LogText.oneLine(instance);
        }

        /** The run as one sentence. */
        public String note() {
            return "airlock " + instance + " started in record " + startSeq
                    + " and has no stop record: it is still running, or it was killed or crashed";
        }
    }

    public AuditReport {
        Objects.requireNonNull(outcome, "outcome");
        if ((problem == null) != (outcome == Outcome.INTACT)) {
            throw new IllegalArgumentException("problem: given exactly when the log is not intact");
        }
        problem = problem == null ? null : LogText.oneLine(problem);
        openCalls = List.copyOf(openCalls);
        openRuns = List.copyOf(openRuns);
    }

    /** Every open call, then every open run, each as one sentence. */
    public List<String> notes() {
        List<String> notes = new ArrayList<>();
        openCalls.forEach(call -> notes.add(call.note()));
        openRuns.forEach(run -> notes.add(run.note()));
        return notes;
    }
}
