package io.github.yineeng.airlock.core.canonical;

/**
 * A value that has no exact canonical form. The message names where in the value the problem is
 * (such as {@code $.arguments.amount}) but never repeats the value itself, which may be sensitive.
 */
public final class CanonicalJsonException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    CanonicalJsonException(String message) {
        super(message);
    }
}
