package io.github.yineeng.airlock.core.policy;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Where a field sits in a tool call's arguments, written with dots for nested fields:
 * {@code amount}, or {@code fields.email} for the {@code email} field inside {@code fields}.
 *
 * <p>Each part may use letters, digits, {@code _} and {@code -}. Field names containing other
 * characters (including dots) cannot be written in a policy.
 */
public record FieldPath(List<String> segments) {

    private static final Pattern SEGMENT = Pattern.compile("[A-Za-z0-9_-]+");

    public FieldPath {
        segments = List.copyOf(segments);
        if (segments.isEmpty() || !segments.stream().allMatch(s -> SEGMENT.matcher(s).matches())) {
            throw new IllegalArgumentException("invalid field path: " + segments);
        }
    }

    /** True if {@code name} can be one part of a path. False for {@code a.b}, which is two parts. */
    static boolean isValidSegment(String name) {
        return SEGMENT.matcher(name).matches();
    }

    /** Parses {@code a.b.c}. Returns empty for anything that is not a valid path. */
    static Optional<FieldPath> parse(String dotted) {
        // The -1 keeps empty parts, so "a..b", ".a" and "a." are rejected instead of silently fixed.
        List<String> parts = Arrays.asList(dotted.split("\\.", -1));
        if (parts.stream().allMatch(s -> SEGMENT.matcher(s).matches())) {
            return Optional.of(new FieldPath(parts));
        }
        return Optional.empty();
    }

    @Override
    public String toString() {
        return String.join(".", segments);
    }
}
