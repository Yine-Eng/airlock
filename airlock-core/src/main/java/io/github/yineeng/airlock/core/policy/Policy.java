package io.github.yineeng.airlock.core.policy;

import java.util.List;

/**
 * A loaded, validated policy: the rulebook. Read one with {@link PolicyLoader}.
 *
 * <p>There is deliberately no "default decision" setting. A call that matches no rule is always
 * denied, and a policy file cannot change that.
 *
 * @param version the policy file format version; only {@value PolicyLoader#SUPPORTED_VERSION}
 *     exists
 * @param rules the rules, in file order. Order never changes a decision; it is kept only so
 *     messages can point at the file.
 */
public record Policy(int version, List<Rule> rules) {

    public Policy {
        rules = List.copyOf(rules);
    }
}
