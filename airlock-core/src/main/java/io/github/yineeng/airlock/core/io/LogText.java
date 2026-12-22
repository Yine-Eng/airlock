package io.github.yineeng.airlock.core.io;

import java.util.List;

/**
 * Makes text safe to write into airlock's log, which is read one line per record.
 *
 * <p>Text from outside airlock (a key in a file someone else wrote, a tool name from an upstream
 * server, a parser's message quoting either) could otherwise start a new line that looks like one
 * of airlock's own records, or make a terminal show something other than what was written.
 */
public final class LogText {

    private LogText() {
    }

    /**
     * The text on one line, with nothing in it that can break the line or change how it is shown.
     * Line feeds, carriage returns and tabs become {@code \n}, {@code \r} and {@code \t}. Every
     * other control character, Unicode line and paragraph separator, invisible formatting character
     * (such as the ones that reverse the direction of text) and lone surrogate becomes
     * {@code \}{@code uXXXX}. Everything else, accented and non-Latin letters included, is kept as
     * it is.
     *
     * <p>A backslash is kept as it is, so Windows paths stay readable. The result is for people to
     * read, not to turn back into the original: {@code \n} in it may have been a line feed or the
     * two characters {@code \} and {@code n}. Either way it is never a line break.
     */
    public static String oneLine(String text) {
        if (text == null) {
            return "null";
        }
        StringBuilder out = new StringBuilder(text.length());
        text.codePoints().forEach(codePoint -> {
            String escaped = escape(codePoint);
            if (escaped == null) {
                out.appendCodePoint(codePoint);
            } else {
                out.append(escaped);
            }
        });
        return out.toString();
    }

    /**
     * A summary followed by a list, one item per line, e.g. {@code invalid policy p.yaml:\n  - a\n  - b}.
     * The summary and each item are first put on one line with {@link #oneLine}, so the only line
     * breaks are the list's own.
     */
    public static String list(String summary, List<String> items) {
        return oneLine(summary) + ":\n  - " + String.join("\n  - ", items.stream().map(LogText::oneLine).toList());
    }

    /** How to write the code point, or null to keep it as it is. */
    private static String escape(int codePoint) {
        switch (codePoint) {
            case '\n':
                return "\\n";
            case '\r':
                return "\\r";
            case '\t':
                return "\\t";
            default:
                break;
        }
        return switch (Character.getType(codePoint)) {
            case Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR,
                    Character.SURROGATE -> unicodeEscape(codePoint);
            default -> null;
        };
    }

    /** {@code \}{@code uXXXX}, or two of them for a code point beyond the first 65,536. */
    private static String unicodeEscape(int codePoint) {
        StringBuilder out = new StringBuilder(12);
        for (char c : Character.toChars(codePoint)) {
            out.append("\\u").append(String.format("%04x", (int) c));
        }
        return out.toString();
    }
}
