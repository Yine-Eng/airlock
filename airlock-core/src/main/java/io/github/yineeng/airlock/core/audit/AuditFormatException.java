package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.io.LogText;

/**
 * A line of the audit log is not a record as airlock writes it. The message is safe to print on
 * one line: anything taken from the line is escaped.
 */
public final class AuditFormatException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final boolean unsupportedVersion;

    private AuditFormatException(String message, boolean unsupportedVersion) {
        super(LogText.oneLine(message));
        this.unsupportedVersion = unsupportedVersion;
    }

    static AuditFormatException invalid(String message) {
        return new AuditFormatException(message, false);
    }

    static AuditFormatException unsupportedVersion(String message) {
        return new AuditFormatException(message, true);
    }

    /**
     * Whether the line is a record of a format version this airlock does not know, perhaps written by
     * a newer airlock: it cannot be checked, which is not the same as being damaged.
     */
    public boolean unsupportedVersion() {
        return unsupportedVersion;
    }
}
