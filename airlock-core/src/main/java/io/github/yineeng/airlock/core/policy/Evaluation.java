package io.github.yineeng.airlock.core.policy;

import java.util.List;
import java.util.Objects;

/**
 * The outcome of checking one call against the policy.
 *
 * <p>{@code reason} is written for the operator and the audit log: it names rules and fields.
 * It is not meant to be shown to the agent as is, because it would reveal how the policy works.
 *
 * @param decision what happens to the call
 * @param matchedRules ids of the rules that produced the decision, in file order; empty when no
 *     rule matched or the call was denied before rules could be applied
 * @param reason why, in plain words
 */
public record Evaluation(Decision decision, List<String> matchedRules, String reason) {

    public Evaluation {
        Objects.requireNonNull(decision, "decision");
        matchedRules = List.copyOf(matchedRules);
        Objects.requireNonNull(reason, "reason");
    }
}
