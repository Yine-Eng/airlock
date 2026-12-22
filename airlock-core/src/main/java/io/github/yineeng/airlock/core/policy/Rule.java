package io.github.yineeng.airlock.core.policy;

import java.util.List;
import java.util.Objects;

/**
 * One rule from the policy file.
 *
 * <p>A rule matches a call when the tool name is exactly {@code tool} and every field condition
 * in {@code when} passes. A rule with no conditions matches every call to its tool.
 *
 * @param id unique, human-chosen name, shown in decisions and audit records
 * @param tool the exposed tool name, e.g. {@code brokerage__transfer}
 * @param decision what happens to a matching call
 * @param when the field conditions; all must pass
 */
public record Rule(String id, String tool, Decision decision, List<FieldCondition> when) {

    public Rule {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(tool, "tool");
        Objects.requireNonNull(decision, "decision");
        when = List.copyOf(when);
    }

    /**
     * The checks for one field, e.g. {@code amount: { gt: 0, lte: 1000 }}. All must pass.
     */
    public record FieldCondition(FieldPath field, List<Check> checks) {
        public FieldCondition {
            Objects.requireNonNull(field, "field");
            checks = List.copyOf(checks);
        }
    }
}
