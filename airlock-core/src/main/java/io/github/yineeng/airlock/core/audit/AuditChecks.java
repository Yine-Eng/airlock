package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.Objects;
import java.util.regex.Pattern;

/** The checks and clean-ups every audit field goes through when an event or record is made. */
final class AuditChecks {

    /** 12 lowercase hex digits: a call's ref or an airlock process's instance id. */
    static final Pattern REF = Pattern.compile("[0-9a-f]{12}");

    /** 64 lowercase hex digits. */
    static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    /** The largest whole number every JSON reader holds exactly (2^53 - 1). */
    static final long MAX_COUNT = 9_007_199_254_740_991L;

    private AuditChecks() {
    }

    /** Outside text, escaped so it stays on one line. */
    static String text(String value, String name) {
        return LogText.oneLine(Objects.requireNonNull(value, name));
    }

    /** An escaped reason cut to {@link AuditEvent#MAX_REASON} characters. Cutting twice changes nothing. */
    static String cut(String reason) {
        if (reason.codePointCount(0, reason.length()) <= AuditEvent.MAX_REASON) {
            return reason;
        }
        int end = reason.offsetByCodePoints(0, AuditEvent.MAX_REASON - AuditEvent.CUT.length());
        return reason.substring(0, end) + AuditEvent.CUT;
    }

    static String ref(String value, String name) {
        if (value == null || !REF.matcher(value).matches()) {
            throw new IllegalArgumentException(name + ": must be 12 lowercase hex digits");
        }
        return value;
    }

    static String sha256(String value, String name) {
        if (value == null || !SHA256.matcher(value).matches()) {
            throw new IllegalArgumentException(name + ": must be 64 lowercase hex digits");
        }
        return value;
    }

    static void count(long value, long min, String name) {
        if (value < min || value > MAX_COUNT) {
            throw new IllegalArgumentException(name + ": must be a whole number from " + min + " to " + MAX_COUNT);
        }
    }
}
