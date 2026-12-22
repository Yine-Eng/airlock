package io.github.yineeng.airlock.core.lock;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.List;

/** A lockfile that cannot be read or written, with every problem found. */
public final class LockfileException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Not serialized: this exception is never sent anywhere. */
    private final transient List<String> problems;

    LockfileException(String message) {
        super(LogText.oneLine(message));
        this.problems = List.of(getMessage());
    }

    LockfileException(String summary, List<String> problems) {
        super(LogText.list(summary, problems));
        this.problems = problems.stream().map(LogText::oneLine).toList();
    }

    /** Each problem on its own. */
    public List<String> problems() {
        return problems;
    }
}
