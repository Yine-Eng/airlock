package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.io.LogText;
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
 * @param notes things worth knowing that are not damage, such as a call with no result yet
 */
public record AuditReport(Outcome outcome, String problem, long records, long starts, long stops, long sealed,
        AuditHead head, List<String> notes) {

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

    public AuditReport {
        Objects.requireNonNull(outcome, "outcome");
        if ((problem == null) != (outcome == Outcome.INTACT)) {
            throw new IllegalArgumentException("problem: given exactly when the log is not intact");
        }
        problem = problem == null ? null : LogText.oneLine(problem);
        notes = notes.stream().map(LogText::oneLine).toList();
    }
}
