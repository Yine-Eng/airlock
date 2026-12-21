package io.github.yineeng.airlock.core.canonical;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Writes parsed JSON in its one standard form, as defined by RFC 8785 (the JSON Canonicalization
 * Scheme): object keys sorted, no extra whitespace, one fixed way to write every string and
 * number. Two values that mean the same thing always produce exactly the same text, so the text
 * can be fingerprinted.
 *
 * <p>One deliberate difference: RFC 8785 writes every number as a binary double, so a number with
 * more precision than a double holds would be silently rounded ({@code 1000.00000000000001}
 * becomes {@code 1000}). Here such a number is rejected instead, because the standard form must
 * mean exactly what was sent. Every value this class accepts is written exactly as RFC 8785
 * writes it.
 *
 * <p>Input is parsed JSON as Java objects: {@code null}, Boolean, String, Number, Map with String
 * keys, and List.
 */
public final class CanonicalJson {

    /** Deeper nesting is rejected rather than risking a stack overflow. */
    static final int MAX_DEPTH = 1000;

    private CanonicalJson() {
    }

    /**
     * Returns the canonical text of a parsed JSON value.
     *
     * @throws CanonicalJsonException if the value cannot be written exactly: a number with more
     *     precision than a double, not-a-number or infinity, text that is not valid Unicode, a
     *     non-text map key, an unsupported type, or nesting deeper than {@value #MAX_DEPTH}
     */
    public static String write(Object value) {
        StringBuilder out = new StringBuilder();
        write(value, out, "$", 0);
        return out.toString();
    }

    private static void write(Object value, StringBuilder out, String path, int depth) {
        if (depth > MAX_DEPTH) {
            throw new CanonicalJsonException(path + ": nested more than " + MAX_DEPTH + " levels deep");
        }
        switch (value) {
            case null -> out.append("null");
            case Boolean b -> out.append(b ? "true" : "false");
            case String s -> writeString(s, out, path);
            case Number n -> out.append(number(n, path));
            case Map<?, ?> map -> writeObject(map, out, path, depth);
            case List<?> list -> writeArray(list, out, path, depth);
            default -> throw new CanonicalJsonException(path + ": " + value.getClass().getSimpleName() + " is not a JSON value");
        }
    }

    private static void writeObject(Map<?, ?> map, StringBuilder out, String path, int depth) {
        List<String> keys = new ArrayList<>(map.size());
        for (Object key : map.keySet()) {
            if (!(key instanceof String s)) {
                throw new CanonicalJsonException(path + ": object key " + key + " is not text");
            }
            keys.add(s);
        }
        // RFC 8785 sorts keys by their UTF-16 code units, which is exactly what String.compareTo does.
        keys.sort(String::compareTo);
        out.append('{');
        for (int i = 0; i < keys.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            String key = keys.get(i);
            String keyPath = path + "." + key;
            writeString(key, out, keyPath);
            out.append(':');
            write(map.get(key), out, keyPath, depth + 1);
        }
        out.append('}');
    }

    private static void writeArray(List<?> list, StringBuilder out, String path, int depth) {
        out.append('[');
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                out.append(',');
            }
            write(list.get(i), out, path + "[" + i + "]", depth + 1);
        }
        out.append(']');
    }

    // ---- strings -------------------------------------------------------------------------------

    /**
     * RFC 8785 string form: only the quote, the backslash and control characters are escaped;
     * everything else, including all non-ASCII text, is written as itself.
     */
    private static void writeString(String s, StringBuilder out, String path) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
                out.append(c).append(s.charAt(++i)); // a valid pair, such as an emoji
                continue;
            }
            if (Character.isSurrogate(c)) {
                // JSON can smuggle in "\ud800" on its own, which is not a real character.
                throw new CanonicalJsonException(path + ": text is not valid Unicode (unpaired surrogate)");
            }
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    // ---- numbers -------------------------------------------------------------------------------

    private static String number(Number n, String path) {
        double d;
        if (n instanceof Double || n instanceof Float) {
            d = n.doubleValue();
            if (!Double.isFinite(d)) {
                throw new CanonicalJsonException(path + ": not-a-number and infinity have no JSON form");
            }
        } else {
            BigDecimal exact = exactValue(n, path);
            d = Double.parseDouble(exact.toString()); // correctly rounded to the nearest double
            if (!Double.isFinite(d)) {
                throw new CanonicalJsonException(path + ": number is too large for canonical JSON");
            }
            if (shortest(d).compareTo(exact) != 0) {
                throw new CanonicalJsonException(path + ": number has more precision than canonical JSON "
                        + "(RFC 8785) can hold, so it cannot be written exactly");
            }
        }
        return format(d);
    }

    private static BigDecimal exactValue(Number n, String path) {
        return switch (n) {
            case BigDecimal b -> b;
            case BigInteger b -> new BigDecimal(b);
            case Long l -> BigDecimal.valueOf(l);
            case Integer i -> BigDecimal.valueOf(i);
            case Short s -> BigDecimal.valueOf(s);
            case Byte b -> BigDecimal.valueOf(b);
            default -> throw new CanonicalJsonException(path + ": unsupported number type " + n.getClass().getSimpleName());
        };
    }

    /**
     * The decimal with the fewest digits that reads back as exactly {@code d}; among those, the one
     * closest to {@code d}'s true value (ties to an even last digit). This is the digit choice of
     * JavaScript's Number-to-String, which RFC 8785 uses.
     *
     * <p>Java's Double.toString is not used: it always writes at least two digits, and for some
     * values its second digit differs (it writes 4.9E-324 where RFC 8785 requires 5e-324).
     */
    static BigDecimal shortest(double d) {
        if (d == 0) {
            return BigDecimal.ZERO;
        }
        BigDecimal exact = new BigDecimal(d); // the double's true binary value, every digit
        for (int digits = 1; digits <= 17; digits++) {
            BigDecimal candidate = exact.round(new MathContext(digits, RoundingMode.HALF_EVEN));
            if (Double.parseDouble(candidate.toString()) == d) {
                return candidate.stripTrailingZeros();
            }
        }
        throw new AssertionError("every double round-trips in 17 digits: " + d);
    }

    /** JavaScript's Number-to-String layout (ECMA-262, Number::toString), as RFC 8785 requires. */
    static String format(double d) {
        if (d == 0) {
            return "0"; // also for -0
        }
        if (d < 0) {
            return "-" + format(-d);
        }
        BigDecimal value = shortest(d);
        String digits = value.unscaledValue().toString(); // no trailing zeros
        int k = digits.length();
        int n = k - value.scale(); // value = 0.digits x 10^n
        if (k <= n && n <= 21) {
            return digits + "0".repeat(n - k); // 295147905179352830000
        }
        if (0 < n && n <= 21) {
            return digits.substring(0, n) + "." + digits.substring(n); // 1424953923781206.2
        }
        if (-6 < n && n <= 0) {
            return "0." + "0".repeat(-n) + digits; // 0.000001
        }
        int exponent = n - 1;
        String sign = exponent < 0 ? "-" : "+";
        String mantissa = k == 1 ? digits : digits.charAt(0) + "." + digits.substring(1);
        return mantissa + "e" + sign + Math.abs(exponent); // 1e+21, 9.999999999999997e-7
    }
}
