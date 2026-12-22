package io.github.yineeng.airlock.core.approval;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.StreamWriteFeature;
import tools.jackson.core.json.JsonWriteFeature;
import tools.jackson.core.util.DefaultIndenter;
import tools.jackson.core.util.DefaultPrettyPrinter;
import tools.jackson.core.util.Separators;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/** Strict reading and stable writing of the small JSON files that approvals are made of. */
final class ApprovalJson {

    static final Pattern REF = Pattern.compile("[0-9a-f]{12}");
    static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    /** Rejects duplicate keys and trailing data, and reads decimals exactly. */
    static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    /** Two-space indents and "\n" on every system, so a file reads the same wherever it was written. */
    private static final DefaultPrettyPrinter PRETTY = new DefaultPrettyPrinter()
            .withObjectIndenter(new DefaultIndenter("  ", "\n"))
            .withArrayIndenter(new DefaultIndenter("  ", "\n"));

    /**
     * For showing a call to a person. Everything outside printable ASCII is written as a JSON
     * escape (backslash, u, four hex digits), so nothing in the call can move the cursor, change
     * colours, reverse the text that follows or pass for a different character. Decimals are written out in full
     * ({@code 1000000}, not {@code 1E+6}).
     */
    private static final JsonMapper DISPLAY = JSON.rebuild()
            .enable(JsonWriteFeature.ESCAPE_NON_ASCII)
            .enable(StreamWriteFeature.WRITE_BIGDECIMAL_AS_PLAIN)
            .build();

    private static final DefaultPrettyPrinter DISPLAY_INDENTED = new DefaultPrettyPrinter()
            .withObjectIndenter(new DefaultIndenter("  ", "\n"))
            .withArrayIndenter(new DefaultIndenter("  ", "\n"))
            .withSeparators(Separators.createDefaultInstance().withObjectNameValueSpacing(Separators.Spacing.AFTER));

    private ApprovalJson() {
    }

    /** A value as JSON for a person to read: see {@link #DISPLAY}. */
    static String display(Object value, boolean indented) {
        return indented ? DISPLAY.writer().with(DISPLAY_INDENTED).writeValueAsString(value)
                : DISPLAY.writeValueAsString(value);
    }

    /** The fields in the order given, indented, ending with a newline. */
    static String write(Map<String, Object> fields) {
        return JSON.writer().with(PRETTY).writeValueAsString(fields) + "\n";
    }

    /** Parses a JSON object and checks it has exactly the expected keys. */
    static Fields read(String json, String source, String what, Set<String> keys) {
        return read(json, source, what, keys, Set.of());
    }

    /** Parses a JSON object and checks it has all the required keys, and no keys but those and the optional ones. */
    static Fields read(String json, String source, String what, Set<String> keys, Set<String> optionalKeys) {
        Object value;
        try {
            value = JSON.readValue(json, Object.class);
        } catch (JacksonException e) {
            throw new ApprovalFileException("cannot read " + what + " " + source,
                    List.of("not valid JSON: " + e.getOriginalMessage()));
        }
        if (!(value instanceof Map<?, ?> map)) {
            throw new ApprovalFileException("cannot read " + what + " " + source, List.of("must be a JSON object"));
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> fields = (Map<String, Object>) map;
        return new Fields(fields, keys, optionalKeys, "cannot read " + what + " " + source);
    }

    /** The fields of one file, read with every problem collected before any is reported. */
    static final class Fields {

        private final Map<String, Object> map;
        private final String summary;
        private final List<String> problems = new ArrayList<>();

        private Fields(Map<String, Object> map, Set<String> keys, Set<String> optionalKeys, String summary) {
            this.map = map;
            this.summary = summary;
            Set<String> allowed = new TreeSet<>(keys);
            allowed.addAll(optionalKeys);
            String expected = String.join(", ", allowed);
            for (String key : new TreeSet<>(map.keySet())) {
                if (!allowed.contains(key)) {
                    problems.add(key + ": unknown key (expected: " + expected + ")");
                }
            }
            for (String key : new TreeSet<>(keys)) {
                if (!map.containsKey(key)) {
                    problems.add(key + ": missing");
                }
            }
        }

        void version(int expected) {
            Object v = map.get("version");
            if (map.containsKey("version") && !(v instanceof Integer i && i == expected)) {
                problems.add("version: must be " + expected);
            }
        }

        /** A text field that must match the format; null if it is missing (or optional and absent) or wrong. */
        String text(String key, Pattern format, String formatDescription) {
            Object v = map.get(key);
            if (!map.containsKey(key)) {
                return null;
            }
            if (!(v instanceof String s) || (format != null && !format.matcher(s).matches())) {
                problems.add(key + ": must be " + formatDescription);
                return null;
            }
            return s;
        }

        /** A time written as an ISO-8601 instant in UTC, e.g. 2026-12-22T10:15:30Z; null if missing or wrong. */
        Instant instant(String key) {
            Object v = map.get(key);
            if (!map.containsKey(key)) {
                return null;
            }
            if (v instanceof String s && s.endsWith("Z")) {
                try {
                    return Instant.parse(s);
                } catch (DateTimeParseException e) {
                    // reported below
                }
            }
            problems.add(key + ": must be a UTC time such as 2026-12-22T10:15:30Z");
            return null;
        }

        void problem(String problem) {
            problems.add(problem);
        }

        /** Throws if any problem was found. */
        void check() {
            if (!problems.isEmpty()) {
                throw new ApprovalFileException(summary, problems);
            }
        }
    }
}
