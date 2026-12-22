package io.github.yineeng.airlock.core.approval;

import io.github.yineeng.airlock.core.io.LogText;
import java.util.List;

/** An approval file that cannot be read, with every problem found. */
public final class ApprovalFileException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Not serialized: this exception is never sent anywhere. */
    private final transient List<String> problems;

    ApprovalFileException(String summary, List<String> problems) {
        super(LogText.list(summary, problems));
        this.problems = problems.stream().map(LogText::oneLine).toList();
    }

    /** Each problem on its own. */
    public List<String> problems() {
        return problems;
    }
}
