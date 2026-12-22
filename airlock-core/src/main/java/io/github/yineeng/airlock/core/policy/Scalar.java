package io.github.yineeng.airlock.core.policy;

import java.math.BigDecimal;
import java.util.Objects;

/**
 * A single value written in a policy: text, a number or true/false. Lists and mappings are not
 * scalars.
 */
public sealed interface Scalar {

    /** A text value. */
    record Text(String value) implements Scalar {
        public Text {
            Objects.requireNonNull(value, "value");
        }

        @Override
        public String toString() {
            return '"' + value + '"';
        }
    }

    /**
     * A number, held as an exact decimal.
     *
     * <p>Trailing zeros are removed when it is created, so {@code 1000}, {@code 1000.0} and
     * {@code 1e3} all become the same value and compare equal.
     */
    record Num(BigDecimal value) implements Scalar {
        public Num {
            value = Objects.requireNonNull(value, "value").stripTrailingZeros();
        }

        @Override
        public String toString() {
            return value.toPlainString();
        }
    }

    /** {@code true} or {@code false}. */
    record Bool(boolean value) implements Scalar {
        @Override
        public String toString() {
            return Boolean.toString(value);
        }
    }
}
