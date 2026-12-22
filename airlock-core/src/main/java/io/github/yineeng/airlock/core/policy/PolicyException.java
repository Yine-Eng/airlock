package io.github.yineeng.airlock.core.policy;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.List;

/**
 * A policy file that cannot be used. When the file parses but has mistakes, every mistake found is
 * listed, so they can all be fixed at once.
 */
public final class PolicyException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Not serialized: List.copyOf gives an immutable list, and this exception is never sent anywhere. */
    private final transient List<String> problems;

    PolicyException(String source, List<String> problems) {
        super(LogText.list("invalid policy " + source, problems));
        this.problems = problems.stream().map(LogText::oneLine).toList();
    }

    PolicyException(String message) {
        this(message, (Throwable) null);
    }

    PolicyException(String message, Throwable cause) {
        super(LogText.oneLine(message), cause);
        this.problems = List.of(getMessage());
    }

    /** Each mistake on its own, e.g. {@code rules[0] 'small-transfers': when.amount.gt: must be a number}. */
    public List<String> problems() {
        return problems;
    }
}
