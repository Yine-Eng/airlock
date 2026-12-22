package io.github.yineeng.airlock.core.policy;

import static io.github.yineeng.airlock.core.policy.ToolSchemaTest.schema;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class PolicyToolCheckTest {

    /** The mock brokerage's tools, with their real input schemas. */
    private static final Map<String, Map<String, Object>> BROKERAGE = Map.of(
            "brokerage__get_balance", schema("""
                    {"type": "object", "properties": {"account_id": {"type": "string"}}}
                    """),
            "brokerage__place_order", schema("""
                    {"type": "object", "properties": {
                      "account_id": {"type": "string"},
                      "symbol": {"type": "string"},
                      "side": {"type": "string", "enum": ["BUY", "SELL"]},
                      "quantity": {"type": "integer", "minimum": 1},
                      "limit_price": {"type": "number"},
                      "dry_run": {"type": "boolean"}
                    }}
                    """),
            "brokerage__transfer", schema("""
                    {"type": "object", "properties": {
                      "from_account": {"type": "string"},
                      "to_account": {"type": "string"},
                      "amount": {"type": "number"},
                      "currency": {"type": "string", "enum": ["USD"]},
                      "memo": {"type": "string"},
                      "dry_run": {"type": "boolean"}
                    }}
                    """),
            "brokerage__update_account", schema("""
                    {"type": "object", "properties": {
                      "account_id": {"type": "string"},
                      "fields": {"type": "object", "properties": {
                        "email": {"type": "string"},
                        "phone": {"type": "string"},
                        "address": {"type": "string"}
                      }}
                    }}
                    """),
            "files__search", schema("""
                    {"type": "object", "properties": {
                      "paths": {"type": "array", "items": {"type": "string"}},
                      "limit": {"type": ["integer", "null"]}
                    }}
                    """),
            "clock__now", schema("{\"type\": \"object\"}"));

    private static void check(String yaml) {
        PolicyToolCheck.check(PolicyLoader.parse(yaml, "test.yaml"), BROKERAGE, "test.yaml");
    }

    /** Checks text that must be rejected, and returns the problems reported. */
    private static List<String> problems(String yaml) {
        PolicyException e = catchThrowableOfType(PolicyException.class, () -> check(yaml));
        assertThat(e).as("expected the policy to be rejected").isNotNull();
        return e.problems();
    }

    /** A one-rule policy (id r1) for a tool, with one field condition. */
    private static String rule(String tool, String field, String checks) {
        return """
                version: 1
                rules:
                  - id: r1
                    tool: %s
                    decision: deny
                    when:
                      %s: %s
                """.formatted(tool, field, checks);
    }

    private static String transfer(String field, String checks) {
        return rule("brokerage__transfer", field, checks);
    }

    @Test
    void acceptsAPolicyThatFitsTheTools() {
        assertThatCode(() -> check("""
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
                      dry_run: { present: true, equals: false }
                  - id: sells-only
                    tool: brokerage__place_order
                    decision: allow
                    when:
                      side: { one_of: [SELL] }
                      quantity: { lte: 100 }
                  - id: email-changes
                    tool: brokerage__update_account
                    decision: require_approval
                    when:
                      fields.email: { present: true }
                  - id: search-with-paths
                    tool: files__search
                    decision: allow
                    when:
                      paths: { present: true }
                      limit: { present: false }
                  - id: time
                    tool: clock__now
                    decision: allow
                """)).doesNotThrowAnyException();
    }

    // ---- tools and fields that do not exist ----------------------------------------------------

    @Test
    void rejectsAToolNoUpstreamOffers() {
        assertThat(problems("""
                version: 1
                rules:
                  - { id: typo, tool: brokerage__tranfer, decision: deny }
                  - { id: no-namespace, tool: transfer, decision: deny }
                """)).containsExactly(
                "rules[0] 'typo': tool 'brokerage__tranfer' is not offered by any upstream",
                "rules[1] 'no-namespace': tool 'transfer' is not offered by any upstream");
    }

    @Test
    void saysWhereTheKnownToolsCameFrom() {
        Policy policy = PolicyLoader.parse("""
                version: 1
                rules:
                  - { id: new-tool, tool: brokerage__withdraw, decision: deny }
                """, "test.yaml");

        assertThatThrownBy(() -> PolicyToolCheck.check(policy, BROKERAGE, "in airlock.lock", "test.yaml"))
                .isInstanceOf(PolicyException.class)
                .hasMessage("invalid policy test.yaml:\n  - rules[0] 'new-tool': tool 'brokerage__withdraw' is not in airlock.lock");
    }

    @Test
    void rejectsAFieldTheToolDoesNotHaveAndListsTheRealOnes() {
        assertThat(problems(transfer("ammount", "{ gt: 1000 }"))).containsExactly(
                "rules[0] 'r1': when.ammount: brokerage__transfer has no field 'ammount' "
                        + "(fields: amount, currency, dry_run, from_account, memo, to_account)");
    }

    @Test
    void rejectsAPathIntoAFieldThatIsNotAnObject() {
        assertThat(problems(transfer("amount.cents", "{ gt: 0 }"))).singleElement().asString()
                .startsWith("rules[0] 'r1': when.amount.cents: brokerage__transfer has no field 'amount.cents'");
    }

    @Test
    void rejectsANestedFieldThatDoesNotExist() {
        assertThat(problems(rule("brokerage__update_account", "fields.emial", "{ present: true }")))
                .singleElement().asString()
                .startsWith("rules[0] 'r1': when.fields.emial: brokerage__update_account has no field 'fields.emial'")
                .contains("fields.email");
    }

    @Test
    void saysNoneWhenAToolHasNoFields() {
        assertThat(problems(rule("clock__now", "zone", "{ equals: UTC }")))
                .containsExactly("rules[0] 'r1': when.zone: clock__now has no field 'zone' (fields: none)");
    }

    // ---- number checks -------------------------------------------------------------------------

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "brokerage__transfer       | currency | text",
        "brokerage__transfer       | dry_run  | true/false",
        "brokerage__update_account | fields   | an object",
        "files__search             | paths    | a list",
        "files__search             | limit    | of no single declared type",
    })
    void rejectsNumberChecksOnFieldsThatAreNotNumbers(String tool, String field, String type) {
        assertThat(problems(rule(tool, field, "{ gt: 5 }"))).containsExactly(
                "rules[0] 'r1': when." + field + ".gt: " + field + " is " + type
                        + "; gt, gte, lt and lte need a number field");
    }

    @Test
    void acceptsNumberChecksOnWholeNumberFieldsEvenWithAFractionalLimit() {
        // "more than 1.5 shares" is a sensible rule: it means 2 or more.
        assertThatCode(() -> check(rule("brokerage__place_order", "quantity", "{ gt: 1.5 }")))
                .doesNotThrowAnyException();
    }

    // ---- values under equals and one_of --------------------------------------------------------

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "amount   | { equals: lots }  | \"lots\" is text, but amount is a number",
        "memo     | { equals: 5 }     | 5 is a number, but memo is text",
        "dry_run  | { equals: yes }   | \"yes\" is text, but dry_run is true/false",
        "dry_run  | { equals: 1 }     | 1 is a number, but dry_run is true/false",
        "to_account | { equals: true } | true is true/false, but to_account is text",
    })
    void rejectsAValueOfTheWrongTypeForTheField(String field, String checks, String problem) {
        assertThat(problems(transfer(field, checks))).containsExactly("rules[0] 'r1': when." + field + ".equals: " + problem);
    }

    @Test
    void rejectsAFractionOnAWholeNumberField() {
        assertThat(problems(rule("brokerage__place_order", "quantity", "{ equals: 1.5 }"))).containsExactly(
                "rules[0] 'r1': when.quantity.equals: 1.5 is not a whole number, but quantity is a whole number");
    }

    @ParameterizedTest
    @ValueSource(strings = {"10", "10.0", "1e3"})
    void acceptsWholeNumbersOnAWholeNumberFieldHoweverTheyAreWritten(String value) {
        assertThatCode(() -> check(rule("brokerage__place_order", "quantity", "{ equals: " + value + " }")))
                .doesNotThrowAnyException();
    }

    @Test
    void rejectsAValueTheToolWouldNeverAccept() {
        // A rule for side "buy" would silently never fire: the tool only takes "BUY" and "SELL".
        assertThat(problems(rule("brokerage__place_order", "side", "{ equals: buy }"))).containsExactly(
                "rules[0] 'r1': when.side.equals: \"buy\" is not an allowed value of side (allowed: \"BUY\", \"SELL\")");
    }

    @Test
    void checksEveryValueInOneOf() {
        assertThat(problems(rule("brokerage__place_order", "side", "{ one_of: [BUY, HOLD, 3] }"))).containsExactly(
                "rules[0] 'r1': when.side.one_of[1]: \"HOLD\" is not an allowed value of side (allowed: \"BUY\", \"SELL\")",
                "rules[0] 'r1': when.side.one_of[2]: 3 is a number, but side is text");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
        "brokerage__update_account | fields | an object",
        "files__search             | paths  | a list",
        "files__search             | limit  | of no single declared type",
    })
    void allowsOnlyPresentOnObjectsListsAndUntypedFields(String tool, String field, String type) {
        assertThat(problems(rule(tool, field, "{ equals: x }")))
                .containsExactly("rules[0] 'r1': when." + field + ".equals: " + field + " is " + type + "; only present can check it");
        assertThatCode(() -> check(rule(tool, field, "{ present: true }"))).doesNotThrowAnyException();
    }

    // ---- reporting -----------------------------------------------------------------------------

    @Test
    void reportsEveryProblemAtOnceInRuleOrder() {
        assertThatThrownBy(() -> check("""
                version: 1
                rules:
                  - { id: fine, tool: brokerage__get_balance, decision: allow }
                  - { id: bad-tool, tool: brokerage__withdraw, decision: deny }
                  - id: bad-fields
                    tool: brokerage__transfer
                    decision: deny
                    when:
                      amount: { equals: lots }
                      currency: { equals: EUR }
                """))
                .isInstanceOf(PolicyException.class)
                .hasMessage("""
                        invalid policy test.yaml:
                          - rules[1] 'bad-tool': tool 'brokerage__withdraw' is not offered by any upstream
                          - rules[2] 'bad-fields': when.amount.equals: "lots" is text, but amount is a number
                          - rules[2] 'bad-fields': when.currency.equals: "EUR" is not an allowed value of currency (allowed: "USD")""");
    }
}
