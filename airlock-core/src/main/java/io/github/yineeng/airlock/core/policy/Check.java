package io.github.yineeng.airlock.core.policy;

import java.math.BigDecimal;
import java.util.List;
import java.util.Objects;

/**
 * One test applied to one field of a tool call's arguments, such as {@code gt: 1000}. A field
 * condition holds one or more checks, and all of them must pass.
 */
public sealed interface Check {

    /** The field equals this value. Policy spelling: {@code equals}. */
    record Equals(Scalar value) implements Check {
        public Equals {
            Objects.requireNonNull(value, "value");
        }
    }

    /** The field equals one of these values. Policy spelling: {@code one_of}. */
    record OneOf(List<Scalar> values) implements Check {
        public OneOf {
            values = List.copyOf(values);
        }
    }

    /** The field is a number on the right side of a limit, e.g. {@code gt: 1000}. */
    record Compare(Comparison comparison, BigDecimal limit) implements Check {
        public Compare {
            Objects.requireNonNull(comparison, "comparison");
            limit = Objects.requireNonNull(limit, "limit").stripTrailingZeros();
        }
    }

    /**
     * Whether the field is there at all. Policy spelling: {@code present: true} or
     * {@code present: false}.
     */
    record Present(boolean expected) implements Check {
    }

    /** The four number comparisons. */
    enum Comparison {
        GT("gt"),
        GTE("gte"),
        LT("lt"),
        LTE("lte");

        private final String policyName;

        Comparison(String policyName) {
            this.policyName = policyName;
        }

        public String policyName() {
            return policyName;
        }

        /** True for {@code gt} and {@code gte}, which set a lower limit. */
        public boolean isLowerBound() {
            return this == GT || this == GTE;
        }

        /** True for {@code gt} and {@code lt}, where the limit itself does not pass. */
        public boolean isExclusive() {
            return this == GT || this == LT;
        }
    }
}
