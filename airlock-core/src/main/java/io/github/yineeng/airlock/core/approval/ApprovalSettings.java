package io.github.yineeng.airlock.core.approval;

import java.time.Duration;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * How long approvals last.
 *
 * @param requestTtl how long a held call waits for a person, counted from when it was first held
 * @param approvalTtl how long an approval may go unused, counted from when it was given
 */
public record ApprovalSettings(Duration requestTtl, Duration approvalTtl) {

    /** No limit may be shorter: a person needs time to read the call. */
    public static final Duration MIN = Duration.ofMinutes(1);

    /** No limit may be longer: an approval is for a call happening now, not a standing permission. */
    public static final Duration MAX = Duration.ofHours(24);

    public static final ApprovalSettings DEFAULTS = new ApprovalSettings(Duration.ofHours(1), Duration.ofMinutes(15));

    private static final Pattern DURATION = Pattern.compile("([1-9][0-9]{0,4})([mh])");

    /** @throws IllegalArgumentException if a limit is outside {@link #MIN} to {@link #MAX}, or the approval outlives the request */
    public ApprovalSettings {
        Objects.requireNonNull(requestTtl, "requestTtl");
        Objects.requireNonNull(approvalTtl, "approvalTtl");
        requireWithinBounds("request_ttl", requestTtl);
        requireWithinBounds("approval_ttl", approvalTtl);
        if (approvalTtl.compareTo(requestTtl) > 0) {
            throw new IllegalArgumentException("approval_ttl (" + text(approvalTtl)
                    + ") must not be longer than request_ttl (" + text(requestTtl) + ")");
        }
    }

    /**
     * Reads a limit written as whole minutes or hours, such as {@code 15m} or {@code 1h}. Nothing
     * else is accepted, so there is one way to write each value.
     *
     * @throws IllegalArgumentException if the text is not in that form
     */
    public static Duration duration(String text) {
        Matcher m = DURATION.matcher(Objects.requireNonNull(text, "text"));
        if (!m.matches()) {
            throw new IllegalArgumentException("'" + text + "' is not a duration: use whole minutes or hours, e.g. 15m or 1h");
        }
        long amount = Long.parseLong(m.group(1));
        return m.group(2).equals("m") ? Duration.ofMinutes(amount) : Duration.ofHours(amount);
    }

    private static void requireWithinBounds(String name, Duration value) {
        if (value.compareTo(MIN) < 0 || value.compareTo(MAX) > 0) {
            throw new IllegalArgumentException(name + " (" + text(value) + ") must be between "
                    + text(MIN) + " and " + text(MAX));
        }
    }

    /** A limit as it would be written in the config, e.g. 90m or 1h. */
    public static String text(Duration d) {
        if (d.toSeconds() % 60 != 0) {
            return d.toSeconds() + "s";
        }
        return d.toMinutes() % 60 == 0 && d.toMinutes() > 0 ? d.toHours() + "h" : d.toMinutes() + "m";
    }
}
