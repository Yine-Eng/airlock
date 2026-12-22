package io.github.yineeng.airlock.core.policy;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class DecisionTest {

    /**
     * "The strictest decision wins" relies on this order. If someone reorders the constants, this
     * test fails before any decision can silently get weaker.
     */
    @Test
    void isOrderedFromLeastToMostStrict() {
        assertThat(Decision.values()).containsExactly(Decision.ALLOW, Decision.REQUIRE_APPROVAL, Decision.DENY);
    }

    @Test
    void policyNamesRoundTrip() {
        for (Decision decision : Decision.values()) {
            assertThat(Decision.fromPolicyName(decision.policyName())).contains(decision);
        }
    }
}
