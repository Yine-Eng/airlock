package io.github.yineeng.airlock.core.lock;

import java.util.List;

/** A lockfile that cannot be read or written, with every problem found. */
public final class LockfileException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Not serialized: this exception is never sent anywhere. */
    private final transient List<String> problems;

    LockfileException(String message) {
        super(message);
        this.problems = List.of(message);
    }

    LockfileException(String summary, List<String> problems) {
        super(summary + ":\n  - " + String.join("\n  - ", problems));
        this.problems = List.copyOf(problems);
    }

    /** Each problem on its own. */
    public List<String> problems() {
        return problems;
    }
}
