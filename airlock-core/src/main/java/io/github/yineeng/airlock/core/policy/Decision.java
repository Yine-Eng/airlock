package io.github.yineeng.airlock.core.policy;

import java.util.Arrays;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * What a rule says should happen to a matching call.
 *
 * <p>The constants are declared from least to most strict. When several rules match one call,
 * the strictest decision wins, so this order is part of the security design: do not reorder.
 */
public enum Decision {
    ALLOW("allow"),
    REQUIRE_APPROVAL("require_approval"),
    DENY("deny");

    private final String policyName;

    Decision(String policyName) {
        this.policyName = policyName;
    }

    /** The spelling used in policy files, e.g. {@code require_approval}. */
    public String policyName() {
        return policyName;
    }

    /** Looks up a decision by its exact policy-file spelling. Case matters. */
    public static Optional<Decision> fromPolicyName(String name) {
        return Arrays.stream(values()).filter(d -> d.policyName.equals(name)).findFirst();
    }

    /** All policy-file spellings, for error messages: {@code allow, require_approval, deny}. */
    static String policyNames() {
        return Arrays.stream(values()).map(Decision::policyName).collect(Collectors.joining(", "));
    }
}
