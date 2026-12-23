package io.github.yineeng.airlock.proxy.log;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;

/**
 * An exception as text that is safe to print: escaped with {@link LogText#oneLine} and indented, so
 * nothing in it can start a line that looks like a log record or an {@code airlock:} line. Used by
 * airlock's log backend and by the handlers for failures nothing else caught.
 */
public final class ThrowableText {

    static final String INDENT = "    ";

    private ThrowableText() {
    }

    /**
     * One report: {@code headline} (escaped) on the first line, then the exception on lines of its
     * own. Never throws: if the exception cannot be described, the report says so in one line.
     */
    public static String report(String headline, Throwable throwable) {
        String first = LogText.oneLine(headline);
        try {
            return first + lines(throwable);
        } catch (RuntimeException | StackOverflowError e) {
            // Its toString() or a frame's failed. Name only the failure's class, which is ours to print.
            return first + " (it could not be described: " + e.getClass().getName() + ")";
        }
    }

    /**
     * The exception's text, its stack frames, its suppressed exceptions and its cause, each on a new
     * line indented by at least four spaces. Each line is preceded by a line separator, so the result
     * follows the line it is appended to. An exception already shown is named, not shown again.
     */
    static String lines(Throwable throwable) {
        StringBuilder out = new StringBuilder();
        append(out, throwable, "", INDENT, Collections.newSetFromMap(new IdentityHashMap<>()));
        return out.toString();
    }

    private static void append(StringBuilder out, Throwable throwable, String label, String indent,
            Set<Throwable> shown) {
        String nl = System.lineSeparator();
        if (!shown.add(throwable)) {
            out.append(nl).append(indent).append(label).append("[shown above: ")
                    .append(LogText.oneLine(throwable.toString())).append(']');
            return;
        }
        out.append(nl).append(indent).append(label).append(LogText.oneLine(throwable.toString()));
        for (StackTraceElement frame : throwable.getStackTrace()) {
            out.append(nl).append(indent).append(INDENT).append("at ").append(LogText.oneLine(frame.toString()));
        }
        for (Throwable suppressed : throwable.getSuppressed()) {
            append(out, suppressed, "Suppressed: ", indent + INDENT, shown);
        }
        if (throwable.getCause() != null) {
            append(out, throwable.getCause(), "Caused by: ", indent, shown);
        }
    }
}
