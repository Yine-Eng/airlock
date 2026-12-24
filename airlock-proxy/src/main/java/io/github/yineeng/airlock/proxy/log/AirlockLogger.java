package io.github.yineeng.airlock.proxy.log;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.Arrays;
import org.slf4j.Marker;
import org.slf4j.event.Level;
import org.slf4j.helpers.LegacyAbstractLogger;

/**
 * Writes WARN and ERROR records to stderr, never to stdout, which carries the MCP protocol. A record
 * looks like slf4j-simple's: {@code [thread] WARN logger.name - message}.
 *
 * <p>Everything in a record is escaped with {@link LogText#oneLine}: the thread and logger names,
 * the message with its arguments filled in, and each exception's text. An exception follows on
 * lines of its own, each indented by at least four spaces ({@link ThrowableText}), so no line of it
 * can look like a record or an {@code airlock:} line.
 * Each record is written with one call, so records from different threads never mix.
 */
final class AirlockLogger extends LegacyAbstractLogger {

    private static final long serialVersionUID = 1L;

    AirlockLogger(String name) {
        this.name = name;
    }

    @Override
    public boolean isTraceEnabled() {
        return false;
    }

    @Override
    public boolean isDebugEnabled() {
        return false;
    }

    @Override
    public boolean isInfoEnabled() {
        return false;
    }

    @Override
    public boolean isWarnEnabled() {
        return true;
    }

    @Override
    public boolean isErrorEnabled() {
        return true;
    }

    @Override
    protected String getFullyQualifiedCallerName() {
        return null;
    }

    /** Never throws: a record that cannot be written must not break the call that logged it. */
    @Override
    protected void handleNormalizedLoggingCall(Level level, Marker marker, String messagePattern, Object[] arguments,
            Throwable throwable) {
        String thread = Thread.currentThread().getName();
        String text;
        try {
            text = record(thread, level, name, format(messagePattern, arguments), throwable);
        } catch (RuntimeException | StackOverflowError e) {
            // An argument's or exception's toString() failed: say so instead of losing the record.
            text = head(thread, level, name) + "(this record could not be written: " + e.getClass().getName() + ")";
        }
        try {
            System.err.println(text);
        } catch (RuntimeException e) {
            // stderr itself failed. There is nowhere left to report it.
        }
    }

    /**
     * The message with each {@code {}} replaced by the next argument, as SLF4J does ({@code \{}}
     * stays {@code {}}). SLF4J's own formatter is not used: when an argument's {@code toString()}
     * fails, it prints the failure to stderr itself, unescaped.
     */
    static String format(String pattern, Object[] arguments) {
        if (pattern == null || arguments == null || arguments.length == 0) {
            return String.valueOf(pattern);
        }
        StringBuilder out = new StringBuilder(pattern.length() + 32);
        int from = 0;
        int next = 0;
        while (next < arguments.length) {
            int at = pattern.indexOf("{}", from);
            if (at < 0) {
                break;
            }
            if (at > 0 && pattern.charAt(at - 1) == '\\') {
                out.append(pattern, from, at - 1).append("{}");
            } else {
                Object argument = arguments[next++];
                out.append(pattern, from, at)
                        .append(argument instanceof Object[] array ? Arrays.deepToString(array) : String.valueOf(argument));
            }
            from = at + 2;
        }
        return out.append(pattern, from, pattern.length()).toString();
    }

    /** The whole record, as one string. */
    static String record(String thread, Level level, String logger, String message, Throwable throwable) {
        String text = head(thread, level, logger) + LogText.oneLine(message);
        return throwable == null ? text : text + ThrowableText.lines(throwable);
    }

    private static String head(String thread, Level level, String logger) {
        return "[" + LogText.oneLine(thread) + "] " + level + " " + LogText.oneLine(logger) + " - ";
    }
}
