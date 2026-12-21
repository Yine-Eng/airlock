package io.github.yineeng.airlock.core.policy;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

class PolicyEngineTest {

    private static final Policy POLICY = PolicyLoader.parse("""
            version: 1
            rules:
              - id: read-balances
                tool: brokerage__get_balance
                decision: allow
              - id: small-transfers
                tool: brokerage__transfer
                decision: allow
                when:
                  amount: { gt: 0, lte: 1000 }
                  currency: { equals: USD }
              - id: big-transfers
                tool: brokerage__transfer
                decision: require_approval
                when:
                  amount: { gt: 1000 }
              - id: huge-transfers
                tool: brokerage__transfer
                decision: deny
                when:
                  amount: { gt: 10000 }
              - id: frozen-account
                tool: brokerage__transfer
                decision: deny
                when:
                  from_account: { one_of: [ACC-FROZEN] }
              - id: dry-run-orders
                tool: brokerage__place_order
                decision: allow
                when:
                  dry_run: { equals: true }
              - id: email-changes
                tool: brokerage__update_account
                decision: require_approval
                when:
                  fields.email: { present: true }
              - id: other-account-updates
                tool: brokerage__update_account
                decision: allow
                when:
                  fields.email: { present: false }
            """, "test.yaml");

    private static final PolicyEngine ENGINE = new PolicyEngine(POLICY);

    /** Reads arguments the way airlock will receive them: JSON with exact decimals. */
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .build();

    private static Map<String, Object> json(String text) {
        return JSON.readValue(text, new TypeReference<Map<String, Object>>() { });
    }

    private static Evaluation evaluate(String tool, String argumentsJson) {
        return ENGINE.evaluate(new ToolCall(tool, json(argumentsJson)));
    }

    /** A normal transfer from ACC-1 to ACC-2 in USD, with the given JSON value as the amount. */
    private static Evaluation transfer(String amountJson) {
        return evaluate("brokerage__transfer",
                "{\"from_account\": \"ACC-1\", \"to_account\": \"ACC-2\", \"amount\": " + amountJson + ", \"currency\": \"USD\"}");
    }

    /** The same transfer with the amount given as a Java object, to test each number type. */
    private static Evaluation transferWithAmount(Object amount) {
        Map<String, Object> args = new HashMap<>(Map.of("from_account", "ACC-1", "to_account", "ACC-2", "currency", "USD"));
        args.put("amount", amount);
        return ENGINE.evaluate(new ToolCall("brokerage__transfer", args));
    }

    private static Evaluation of(Decision decision, List<String> rules, String reason) {
        return new Evaluation(decision, rules, reason);
    }

    // ---- everyday decisions --------------------------------------------------------------------

    @Nested
    class Decisions {

        @Test
        void allowsAToolWhoseRuleHasNoConditions() {
            assertThat(evaluate("brokerage__get_balance", "{\"account_id\": \"ACC-1\"}"))
                    .isEqualTo(of(Decision.ALLOW, List.of("read-balances"), "allowed by rule read-balances"));
        }

        @Test
        void allowsASmallTransfer() {
            assertThat(transfer("500"))
                    .isEqualTo(of(Decision.ALLOW, List.of("small-transfers"), "allowed by rule small-transfers"));
        }

        @Test
        void requiresApprovalForABigTransfer() {
            assertThat(transfer("5000")).isEqualTo(
                    of(Decision.REQUIRE_APPROVAL, List.of("big-transfers"), "approval required by rule big-transfers"));
        }

        @Test
        void deniesAToolNoRuleMentions() {
            assertThat(evaluate("brokerage__close_account", "{\"account_id\": \"ACC-1\"}"))
                    .isEqualTo(of(Decision.DENY, List.of(), "denied because no rule allows this call"));
        }

        @Test
        void deniesACallNoRuleMatches() {
            // A negative amount is not "more than 1000", so no approval rule fires. It is also not
            // "more than 0", so the allow rule does not either. Nothing allows it: denied.
            assertThat(transfer("-5000"))
                    .isEqualTo(of(Decision.DENY, List.of(), "denied because no rule allows this call"));
        }

        @ParameterizedTest
        @CsvSource({"Brokerage__transfer", "brokerage__Transfer", "'brokerage__transfer '", "brokerage_transfer", "transfer"})
        void matchesToolNamesExactly(String tool) {
            Evaluation result = ENGINE.evaluate(new ToolCall(tool, json("{\"amount\": 5, \"currency\": \"USD\"}")));

            assertThat(result.decision()).isEqualTo(Decision.DENY);
            assertThat(result.matchedRules()).isEmpty();
        }

        @Test
        void textValuesMustMatchExactly() {
            // "usd" is not "USD". The allow rule does not fire, and the call fails closed.
            Evaluation result = evaluate("brokerage__transfer",
                    "{\"from_account\": \"ACC-1\", \"to_account\": \"ACC-2\", \"amount\": 5, \"currency\": \"usd\"}");

            assertThat(result).isEqualTo(of(Decision.DENY, List.of(), "denied because no rule allows this call"));
        }

        @Test
        void ignoresFieldsNoRuleMentions() {
            // The policy only judges fields its rules name. The upstream server validates the rest.
            Evaluation result = evaluate("brokerage__transfer", """
                    {"from_account": "ACC-1", "to_account": "ACC-2", "amount": 5, "currency": "USD",
                     "memo": null, "extra": {"anything": [1, 2]}}
                    """);

            assertThat(result.decision()).isEqualTo(Decision.ALLOW);
        }
    }

    // ---- the strictest matching rule wins ------------------------------------------------------

    @Nested
    class StrictestWins {

        @Test
        void denyBeatsApprovalBeatsAllow() {
            // 50,000 matches big-transfers (approval) and huge-transfers (deny).
            assertThat(transfer("50000"))
                    .isEqualTo(of(Decision.DENY, List.of("huge-transfers"), "denied by rule huge-transfers"));
        }

        @Test
        void recordsEveryRuleAtTheWinningLevel() {
            Evaluation result = evaluate("brokerage__transfer",
                    "{\"from_account\": \"ACC-FROZEN\", \"to_account\": \"ACC-2\", \"amount\": 50000, \"currency\": \"USD\"}");

            assertThat(result).isEqualTo(of(Decision.DENY, List.of("huge-transfers", "frozen-account"),
                    "denied by rules huge-transfers, frozen-account"));
        }

        @Test
        void aDenyRuleOverridesAnAllowRuleForTheSameCall() {
            // A small transfer the allow rule accepts, from a frozen account.
            Evaluation result = evaluate("brokerage__transfer",
                    "{\"from_account\": \"ACC-FROZEN\", \"to_account\": \"ACC-2\", \"amount\": 5, \"currency\": \"USD\"}");

            assertThat(result).isEqualTo(of(Decision.DENY, List.of("frozen-account"), "denied by rule frozen-account"));
        }

        @ParameterizedTest
        @CsvSource({"5", "5000", "50000", "-5", "0"})
        void ruleOrderNeverChangesTheDecision(String amount) {
            List<Rule> reversed = new ArrayList<>(POLICY.rules());
            Collections.reverse(reversed);
            PolicyEngine reversedEngine = new PolicyEngine(new Policy(1, reversed));
            ToolCall call = new ToolCall("brokerage__transfer", json(
                    "{\"from_account\": \"ACC-FROZEN\", \"to_account\": \"ACC-2\", \"amount\": " + amount + ", \"currency\": \"USD\"}"));

            Evaluation original = ENGINE.evaluate(call);
            Evaluation flipped = reversedEngine.evaluate(call);

            assertThat(flipped.decision()).isEqualTo(original.decision());
            assertThat(flipped.matchedRules()).containsExactlyInAnyOrderElementsOf(original.matchedRules());
        }
    }

    // ---- limits and exact numbers --------------------------------------------------------------

    @Nested
    class Numbers {

        @ParameterizedTest(name = "amount {0} -> {1}")
        @CsvSource({
            "0,                   DENY",
            "0.01,                ALLOW",
            "1000,                ALLOW",
            "1000.00000000000001, REQUIRE_APPROVAL",
            "1000.01,             REQUIRE_APPROVAL",
            "10000,               REQUIRE_APPROVAL",
            "10000.000000000001,  DENY",
        })
        void appliesEachLimitExactlyAtItsEdge(String amount, Decision expected) {
            assertThat(transfer(amount).decision()).isEqualTo(expected);
        }

        static Stream<Arguments> oneThousandInEveryNumberType() {
            return Stream.of(
                    Arguments.of(1000),
                    Arguments.of(1000L),
                    Arguments.of(1000.0),
                    Arguments.of(1000.0f),
                    Arguments.of(new BigDecimal("1000.000")),
                    Arguments.of(new BigDecimal("1E+3")),
                    Arguments.of(BigInteger.valueOf(1000)));
        }

        @ParameterizedTest
        @MethodSource("oneThousandInEveryNumberType")
        void treatsOneNumberTheSameHoweverItIsStored(Object amount) {
            // 1000 is exactly at the allow limit (lte 1000): every spelling must land on the same side.
            assertThat(transferWithAmount(amount).decision()).isEqualTo(Decision.ALLOW);
        }

        @Test
        void comparesHugeNumbersExactly() {
            assertThat(transferWithAmount(new BigInteger("1000000000000000000000000000000")).decision())
                    .isEqualTo(Decision.DENY);
        }

        @ParameterizedTest
        @MethodSource("notFiniteNumbers")
        void deniesNotANumberAndInfinity(Object amount) {
            Evaluation result = transferWithAmount(amount);

            assertThat(result.decision()).isEqualTo(Decision.DENY);
            assertThat(result.reason()).isEqualTo(
                    "denied because amount is not a usable value but rule small-transfers checks it as a single value");
        }

        static Stream<Object> notFiniteNumbers() {
            return Stream.of(Double.NaN, Double.POSITIVE_INFINITY, Float.NEGATIVE_INFINITY);
        }
    }

    // ---- values a rule cannot read: the whole call is denied -----------------------------------

    @Nested
    class UnreadableValues {

        @ParameterizedTest(name = "amount {0}")
        @CsvSource(delimiter = '|', value = {
            "\"5000\"         | text",
            "\"5\"            | text",
            "true             | true/false",
        })
        void deniesAValueOfTheWrongKind(String amount, String kind) {
            // "5" is denied too: small or not, it is not a number, and nothing is converted.
            assertThat(transfer(amount)).isEqualTo(of(Decision.DENY, List.of("small-transfers"),
                    "denied because amount is " + kind + " but rule small-transfers checks it as a number"));
        }

        @ParameterizedTest(name = "amount {0}")
        @CsvSource(delimiter = '|', value = {
            "{\"value\": 5000} | an object",
            "[5000]            | a list",
        })
        void deniesAnObjectOrListWhereOneValueBelongs(String amount, String kind) {
            assertThat(transfer(amount)).isEqualTo(of(Decision.DENY, List.of("small-transfers"),
                    "denied because amount is " + kind + " but rule small-transfers checks it as a single value"));
        }

        @Test
        void deniesNull() {
            assertThat(transfer("null")).isEqualTo(of(Decision.DENY, List.of("small-transfers"),
                    "denied because amount is null, which rule small-transfers cannot check"));
        }

        @Test
        void findsAnUnreadableValueInARuleThatWouldNotOtherwiseMatter() {
            // The amount alone would be allowed. But frozen-account checks from_account as text, and
            // it is a number, so the call is denied: every rule is applied, not just the first match.
            Evaluation result = evaluate("brokerage__transfer",
                    "{\"from_account\": 42, \"to_account\": \"ACC-2\", \"amount\": 5, \"currency\": \"USD\"}");

            assertThat(result).isEqualTo(of(Decision.DENY, List.of("frozen-account"),
                    "denied because from_account is a number but rule frozen-account checks it as text"));
        }

        @Test
        void deniesTextWhereTrueOrFalseBelongs() {
            assertThat(evaluate("brokerage__place_order", "{\"dry_run\": \"true\"}")).isEqualTo(
                    of(Decision.DENY, List.of("dry-run-orders"),
                            "denied because dry_run is text but rule dry-run-orders checks it as true/false"));
        }

        @Test
        void deniesAPathThroughSomethingThatIsNotAnObject() {
            assertThat(evaluate("brokerage__update_account", "{\"account_id\": \"ACC-1\", \"fields\": \"email=x\"}"))
                    .isEqualTo(of(Decision.DENY, List.of("email-changes"),
                            "denied because fields is text, not an object, which rule email-changes cannot check"));
        }

        @Test
        void deniesNullEvenWhenOnlyPresenceIsChecked() {
            // Is {"email": null} "present"? Servers disagree, so it is denied rather than guessed.
            assertThat(evaluate("brokerage__update_account", "{\"fields\": {\"email\": null}}"))
                    .isEqualTo(of(Decision.DENY, List.of("email-changes"),
                            "denied because fields.email is null, which rule email-changes cannot check"));
        }
    }

    // ---- missing fields count against the caller -----------------------------------------------

    @Nested
    class MissingFields {

        @Test
        void aMissingFieldMakesDenyAndApprovalRulesApply() {
            // Leaving the amount out must not avoid a limit: the server might fill in its own value.
            Evaluation result = evaluate("brokerage__transfer",
                    "{\"from_account\": \"ACC-1\", \"to_account\": \"ACC-2\", \"currency\": \"USD\"}");

            assertThat(result).isEqualTo(of(Decision.DENY, List.of("huge-transfers"),
                    "denied by rule huge-transfers (rule huge-transfers was assumed to apply because amount was missing)"));
        }

        @Test
        void aMissingFieldMakesAnAllowRuleNotApply() {
            // dry-run-orders allows only when dry_run is true. Without dry_run, it does not apply.
            assertThat(evaluate("brokerage__place_order", "{\"symbol\": \"AAPL\"}"))
                    .isEqualTo(of(Decision.DENY, List.of(), "denied because no rule allows this call"));
        }

        @ParameterizedTest
        @CsvSource({"true, ALLOW", "false, DENY"})
        void anAllowRuleAppliesWhenTheFieldIsThere(boolean dryRun, Decision expected) {
            assertThat(evaluate("brokerage__place_order", "{\"dry_run\": " + dryRun + "}").decision()).isEqualTo(expected);
        }

        @Test
        void presentChecksTestWhetherTheFieldIsThere() {
            assertThat(evaluate("brokerage__update_account", "{\"fields\": {\"email\": \"a@b.c\"}}")).isEqualTo(
                    of(Decision.REQUIRE_APPROVAL, List.of("email-changes"), "approval required by rule email-changes"));
            assertThat(evaluate("brokerage__update_account", "{\"fields\": {\"phone\": \"555\"}}")).isEqualTo(
                    of(Decision.ALLOW, List.of("other-account-updates"), "allowed by rule other-account-updates"));
        }

        @Test
        void aFieldInsideAMissingObjectIsMissing() {
            // No "fields" at all, so fields.email is not there. The server itself would reject this call.
            assertThat(evaluate("brokerage__update_account", "{\"account_id\": \"ACC-1\"}").decision())
                    .isEqualTo(Decision.ALLOW);
        }
    }

    // ---- failing closed ------------------------------------------------------------------------

    @Nested
    class FailsClosed {

        /** A number that breaks when read, standing in for any unexpected failure. */
        private static final class BrokenNumber extends Number {
            private static final long serialVersionUID = 1L;

            @Override
            public String toString() {
                throw new IllegalStateException("broken");
            }

            @Override
            public int intValue() {
                return 0;
            }

            @Override
            public long longValue() {
                return 0;
            }

            @Override
            public float floatValue() {
                return 0;
            }

            @Override
            public double doubleValue() {
                return 0;
            }
        }

        @Test
        void anUnexpectedErrorIsADenyNotACrash() {
            assertThat(transferWithAmount(new BrokenNumber())).isEqualTo(of(Decision.DENY, List.of(),
                    "denied because checking the call failed unexpectedly (IllegalStateException)"));
        }

        @Test
        void changingTheCallersMapAfterwardsDoesNotChangeTheCall() {
            Map<String, Object> args = new LinkedHashMap<>(json(
                    "{\"from_account\": \"ACC-1\", \"to_account\": \"ACC-2\", \"amount\": 5, \"currency\": \"USD\"}"));
            ToolCall call = new ToolCall("brokerage__transfer", args);

            args.put("amount", 50000);

            assertThat(ENGINE.evaluate(call).decision()).isEqualTo(Decision.ALLOW);
            assertThat(call.arguments()).containsEntry("amount", 5);
        }
    }
}
