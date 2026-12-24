package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.io.LogText;

/**
 * A record could not be added to the audit log. {@link #kind()} says whether the log can still be
 * used. The message is safe to print on one line.
 */
public final class AuditWriteException extends Exception {

    private static final long serialVersionUID = 1L;

    /** Whether the log can still be used after this failure. */
    public enum Kind {
        /**
         * Nothing was written and the log is as it was, so the next record may succeed: the log was
         * busy for too long, the record was too long to write, or a write failed (on a full disk,
         * say) and what it had written was removed again.
         */
        NOT_WRITTEN,
        /**
         * The log can no longer be trusted to continue: it was cut, replaced, deleted or damaged; a
         * write failed part way and what it wrote could not be removed; or a record could not be
         * forced to disk. Every later record is refused too, until airlock is restarted.
         */
        BROKEN
    }

    private final Kind kind;

    AuditWriteException(Kind kind, String message, Throwable cause) {
        super(LogText.oneLine(message), cause);
        this.kind = kind;
    }

    static AuditWriteException notWritten(String message) {
        return new AuditWriteException(Kind.NOT_WRITTEN, message, null);
    }

    static AuditWriteException notWritten(String message, Throwable cause) {
        return new AuditWriteException(Kind.NOT_WRITTEN, message, cause);
    }

    static AuditWriteException broken(String message) {
        return new AuditWriteException(Kind.BROKEN, message, null);
    }

    static AuditWriteException broken(String message, Throwable cause) {
        return new AuditWriteException(Kind.BROKEN, message, cause);
    }

    public Kind kind() {
        return kind;
    }
}
