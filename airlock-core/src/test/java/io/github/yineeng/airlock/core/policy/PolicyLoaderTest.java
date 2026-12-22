package io.github.yineeng.airlock.core.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.github.yineeng.airlock.core.policy.Check.Comparison;
import io.github.yineeng.airlock.core.policy.Rule.FieldCondition;
import java.io.IOException;
import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class PolicyLoaderTest {

    // ---- helpers -------------------------------------------------------------------------------

    private static Policy parse(String yaml) {
        return PolicyLoader.parse(yaml, "test.yaml");
    }

    /** Parses text that must be rejected, and returns the problems reported. */
    private static List<String> problems(String yaml) {
        PolicyException e = catchThrowableOfType(PolicyException.class, () -> parse(yaml));
        assertThat(e).as("expected the policy to be rejected").isNotNull();
        return e.problems();
    }

    /** A valid one-rule policy (id r1, brokerage__transfer, allow) plus the given extra rule lines. */
    private static String oneRule(String extraLines) {
        return """
                version: 1
                rules:
                  - id: r1
                    tool: brokerage__transfer
                    decision: allow
                """ + extraLines;
    }

    /** {@link #oneRule} with a single field condition, e.g. when("amount", "{ gt: 0 }"). */
    private static String when(String field, String checks) {
        return oneRule("    when:\n      " + field + ": " + checks + "\n");
    }

    /** The checks of the only field condition in a one-rule policy. */
    private static List<Check> checksOf(String field, String checks) {
        return parse(when(field, checks)).rules().get(0).when().get(0).checks();
    }

    private static BigDecimal limitOf(String checks) {
        return ((Check.Compare) checksOf("amount", checks).get(0)).limit();
    }

    // ---- valid policies ------------------------------------------------------------------------

    @Nested
    class ValidPolicies {

        @Test
        void readsEveryPartOfARule() {
            Policy policy = parse("""
                    version: 1
                    rules:
                      - id: read-balances
                        tool: brokerage__get_balance
                        decision: allow
                      - id: big-transfers
                        tool: brokerage__transfer
                        decision: require_approval
                        when:
                          amount: { gt: 1000 }
                          currency: { equals: USD }
                      - id: block-test-account
                        tool: brokerage__transfer
                        decision: deny
                        when:
                          to_account: { one_of: [ACC-9999, ACC-0000] }
                    """);

            assertThat(policy.version()).isEqualTo(1);
            assertThat(policy.rules()).containsExactly(
                    new Rule("read-balances", "brokerage__get_balance", Decision.ALLOW, List.of()),
                    new Rule("big-transfers", "brokerage__transfer", Decision.REQUIRE_APPROVAL, List.of(
                            new FieldCondition(path("amount"), List.of(compare(Comparison.GT, "1000"))),
                            new FieldCondition(path("currency"), List.of(new Check.Equals(text("USD")))))),
                    new Rule("block-test-account", "brokerage__transfer", Decision.DENY, List.of(
                            new FieldCondition(path("to_account"), List.of(
                                    new Check.OneOf(List.of(text("ACC-9999"), text("ACC-0000"))))))));
        }

        @Test
        void readsEveryKindOfCheck() {
            assertThat(checksOf("amount", "{ gt: 0, lte: 1000 }"))
                    .containsExactly(compare(Comparison.GT, "0"), compare(Comparison.LTE, "1000"));
            assertThat(checksOf("amount", "{ gte: 1, lt: 5 }"))
                    .containsExactly(compare(Comparison.GTE, "1"), compare(Comparison.LT, "5"));
            assertThat(checksOf("dry_run", "{ present: true, equals: true }"))
                    .containsExactly(new Check.Present(true), new Check.Equals(new Scalar.Bool(true)));
            assertThat(checksOf("memo", "{ present: false }"))
                    .containsExactly(new Check.Present(false));
            assertThat(checksOf("side", "{ one_of: [BUY, 2, false] }"))
                    .containsExactly(new Check.OneOf(List.of(text("BUY"), num("2"), new Scalar.Bool(false))));
        }

        @Test
        void readsNestedFieldPaths() {
            FieldCondition condition = parse(when("fields.email", "{ present: true }")).rules().get(0).when().get(0);

            assertThat(condition.field().segments()).containsExactly("fields", "email");
            assertThat(condition.field()).hasToString("fields.email");
        }

        @Test
        void allowsAnEmptyRuleListWhichDeniesEverything() {
            assertThat(parse("version: 1\nrules: []\n").rules()).isEmpty();
        }

        @Test
        void aRuleWithoutWhenHasNoConditions() {
            assertThat(parse(oneRule("")).rules().get(0).when()).isEmpty();
        }

        @Test
        void loadsFromAFile(@TempDir Path dir) throws IOException {
            Path file = Files.writeString(dir.resolve("policy.yaml"), oneRule(""));

            assertThat(PolicyLoader.load(file).rules()).extracting(Rule::id).containsExactly("r1");
        }

        @Test
        void reportsAMissingFile(@TempDir Path dir) {
            assertThatThrownBy(() -> PolicyLoader.load(dir.resolve("nope.yaml")))
                    .isInstanceOf(PolicyException.class)
                    .hasMessageContaining("policy file not found")
                    .hasMessageContaining("nope.yaml");
        }
    }

    // ---- numbers -------------------------------------------------------------------------------

    @Nested
    class Numbers {

        @Test
        void keepsDecimalsExact() {
            // Both values are too precise for a binary double: read through one, the first becomes
            // exactly 1000 and the second exactly 0.1. The policy would then enforce a different
            // limit from the one written in the file.
            assertThat(limitOf("{ gt: 1000.00000000000001 }")).isEqualByComparingTo("1000.00000000000001");
            assertThat(limitOf("{ gt: 0.10000000000000000001 }")).isEqualByComparingTo("0.10000000000000000001");
        }

        @Test
        void keepsHugeIntegersExact() {
            assertThat(limitOf("{ gt: 123456789012345678901234567890 }"))
                    .isEqualByComparingTo("123456789012345678901234567890");
        }

        @Test
        void differentSpellingsOfOneNumberAreTheSameValue() {
            Check a = checksOf("amount", "{ gt: 1000 }").get(0);
            Check b = checksOf("amount", "{ gt: 1000.00 }").get(0);
            Check c = checksOf("amount", "{ gt: 1e3 }").get(0);

            assertThat(a).isEqualTo(b).isEqualTo(c);
            assertThat(new Scalar.Num(new BigDecimal("1000"))).isEqualTo(new Scalar.Num(new BigDecimal("1000.00")));
        }

        @Test
        void acceptsNegativeLimits() {
            assertThat(limitOf("{ gte: -50.25 }")).isEqualByComparingTo("-50.25");
        }

        @Test
        void rejectsANumberInQuotesWithAHint() {
            assertThat(problems(when("amount", "{ gt: \"1000\" }")))
                    .containsExactly("rules[0] 'r1': when.amount.gt: must be a number (write it without quotes)");
        }

        @ParameterizedTest
        @ValueSource(strings = {".nan", ".inf", "-.inf"})
        void rejectsValuesThatAreNotFiniteNumbers(String yamlValue) {
            // They have no exact decimal value, so reading the file fails outright.
            assertThatThrownBy(() -> parse(when("amount", "{ lt: " + yamlValue + " }")))
                    .isInstanceOf(PolicyException.class)
                    .hasMessageStartingWith("cannot parse policy test.yaml: ")
                    .hasMessageContaining(yamlValue);
        }
    }

    // ---- YAML traps ----------------------------------------------------------------------------

    @Nested
    class YamlTraps {

        @Test
        void rejectsTheSameKeyTwice() {
            // The policy-file version of {"amount": 5, "amount": 5000}.
            assertThatThrownBy(() -> parse(when("amount", "{ lte: 5, lte: 5000 }")))
                    .isInstanceOf(PolicyException.class)
                    .hasMessageContaining("cannot parse policy test.yaml")
                    .hasMessageContaining("Duplicate Object property \"lte\"");
        }

        @Test
        void rejectsTheSameFieldTwiceInWhen() {
            assertThatThrownBy(() -> parse(oneRule("""
                        when:
                          amount: { gt: 0 }
                          amount: { gt: 5000 }
                    """)))
                    .isInstanceOf(PolicyException.class)
                    .hasMessageContaining("Duplicate Object property \"amount\"");
        }

        @Test
        void rejectsASecondDocumentInsteadOfIgnoringIt() {
            assertThatThrownBy(() -> parse(oneRule("") + "---\nversion: 1\nrules: []\n"))
                    .isInstanceOf(PolicyException.class)
                    .hasMessageContaining("cannot parse policy test.yaml");
        }

        @ParameterizedTest
        @ValueSource(strings = {"NO", "no", "yes", "on", "off", "y", "n"})
        void yesNoWordsStayText(String word) {
            // Older YAML reads these as true/false: "the Norway problem", where the country code NO
            // becomes false. A rule like country: { equals: NO } must mean the text "NO".
            assertThat(checksOf("country", "{ equals: " + word + " }"))
                    .containsExactly(new Check.Equals(text(word)));
        }

        @Test
        void rejectsNullAsAValue() {
            assertThat(problems(when("memo", "{ equals: null }"))).containsExactly(
                    "rules[0] 'r1': when.memo.equals: must be a single text, number or true/false value (use one_of for a list)");
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "   \n", "# only a comment\n"})
        void rejectsAnEmptyFile(String yaml) {
            assertThat(problems(yaml)).containsExactly("the file is empty");
        }

        @Test
        void rejectsAFileThatIsNotAMapping() {
            assertThat(problems("- just\n- a list\n"))
                    .containsExactly("the file must be a mapping with 'version' and 'rules'");
        }

        @Test
        void reportsInvalidYamlAsAParseError() {
            assertThatThrownBy(() -> parse("version: 1\nrules: [\n"))
                    .isInstanceOf(PolicyException.class)
                    .hasMessageStartingWith("cannot parse policy test.yaml: ");
        }
    }

    // ---- file and rule structure ---------------------------------------------------------------

    @Nested
    class Structure {

        @Test
        void requiresVersionAndRules() {
            assertThat(problems("{}\n")).containsExactly(
                    "version: is required (use version: 1)",
                    "rules: is required (write 'rules: []' to deny every call)");
        }

        @ParameterizedTest
        @ValueSource(strings = {"2", "0", "\"1\"", "1.5"})
        void acceptsOnlyVersionOne(String version) {
            assertThat(problems("version: " + version + "\nrules: []\n"))
                    .containsExactly("version: must be 1, the only supported version");
        }

        @Test
        void rejectsUnknownTopLevelKeys() {
            // A typo'd or invented setting must never be silently ignored; there is no "default: allow".
            assertThat(problems("version: 1\ndefault: allow\nrules: []\n"))
                    .containsExactly("unknown key 'default' (expected: rules, version)");
        }

        @Test
        void aKeyInTheFileCannotAddALineToTheProblemReport() {
            PolicyException e = catchThrowableOfType(PolicyException.class,
                    () -> parse("version: 1\n\"x\\rairlock: forged\\u001b[2K\": 1\nrules: []\n"));

            assertThat(e.problems()).containsExactly("unknown key 'x\\rairlock: forged\\u001b[2K' (expected: rules, version)");
            assertThat(e.getMessage()).isEqualTo("invalid policy test.yaml:\n  - " + e.problems().get(0));
        }

        @Test
        void requiresRulesToBeAList() {
            assertThat(problems("version: 1\nrules: { id: r1 }\n")).containsExactly("rules: must be a list");
        }

        @Test
        void requiresEachRuleToBeAMapping() {
            assertThat(problems("version: 1\nrules: [ just-text ]\n"))
                    .containsExactly("rules[0]: must be a mapping with id, tool and decision");
        }

        @Test
        void requiresIdToolAndDecision() {
            assertThat(problems("version: 1\nrules:\n  - when: { amount: { gt: 0 } }\n")).containsExactly(
                    "rules[0]: id: is required",
                    "rules[0]: tool: is required",
                    "rules[0]: decision: is required");
        }

        @Test
        void rejectsBlankOrNonTextValues() {
            assertThat(problems("""
                    version: 1
                    rules:
                      - id: r1
                        tool: "  "
                        decision: [allow]
                    """)).containsExactly(
                    "rules[0] 'r1': tool: must be non-empty text",
                    "rules[0] 'r1': decision: must be non-empty text");
        }

        @ParameterizedTest
        @ValueSource(strings = {"Big-Transfers", "big_transfers", "-leading", "has space", "a.b"})
        void rejectsBadRuleIds(String id) {
            String yaml = "version: 1\nrules:\n  - id: '" + id + "'\n    tool: t\n    decision: allow\n";

            assertThat(problems(yaml)).containsExactly(
                    "rules[0]: id '" + id + "' must use lowercase letters, digits and hyphens (max 64)");
        }

        @Test
        void acceptsTheLongestAllowedIdButNotLonger() {
            String max = "a".repeat(64);
            String yaml = "version: 1\nrules:\n  - id: %s\n    tool: t\n    decision: allow\n";

            assertThat(parse(yaml.formatted(max)).rules()).extracting(Rule::id).containsExactly(max);
            assertThat(problems(yaml.formatted(max + "a"))).hasSize(1);
        }

        @Test
        void rejectsDuplicateRuleIds() {
            assertThat(problems("""
                    version: 1
                    rules:
                      - { id: same, tool: a, decision: allow }
                      - { id: other, tool: b, decision: allow }
                      - { id: same, tool: c, decision: deny }
                    """)).containsExactly("rules[2]: duplicate rule id 'same'");
        }

        @Test
        void rejectsUnknownRuleKeys() {
            assertThat(problems(oneRule("    desicion: deny\n")))
                    .containsExactly("rules[0] 'r1': unknown key 'desicion' (expected: decision, id, tool, when)");
        }

        @ParameterizedTest
        @ValueSource(strings = {"Allow", "ALLOW", "approve", "require-approval"})
        void acceptsOnlyTheExactDecisionNames(String decision) {
            String yaml = "version: 1\nrules:\n  - { id: r1, tool: t, decision: " + decision + " }\n";

            assertThat(problems(yaml)).containsExactly(
                    "rules[0] 'r1': decision '" + decision + "' must be one of allow, require_approval, deny");
        }

        @ParameterizedTest
        @ValueSource(strings = {"{}", "[amount]", "amount"})
        void rejectsAWhenThatIsEmptyOrNotAMapping(String when) {
            assertThat(problems(oneRule("    when: " + when + "\n"))).containsExactly(
                    "rules[0] 'r1': when: must be a non-empty mapping of field to checks (leave 'when' out to match every call)");
        }

        @ParameterizedTest
        @ValueSource(strings = {"'fields..email'", "'.amount'", "'amount.'", "'to account'", "'amount[0]'"})
        void rejectsInvalidFieldPaths(String field) {
            String unquoted = field.substring(1, field.length() - 1);

            assertThat(problems(when(field, "{ present: true }"))).containsExactly(
                    "rules[0] 'r1': when." + unquoted + ": is not a valid field path (use names like amount or fields.email)");
        }

        @ParameterizedTest
        @ValueSource(strings = {"{}", "1000", "[gt, 1000]"})
        void rejectsAFieldWithoutChecks(String checks) {
            assertThat(problems(when("amount", checks))).containsExactly(
                    "rules[0] 'r1': when.amount: must be a non-empty mapping of checks, e.g. { gt: 0 } "
                            + "(checks: equals, one_of, gt, gte, lt, lte, present)");
        }

        @Test
        void rejectsUnknownChecks() {
            assertThat(problems(when("amount", "{ greater_than: 1000 }"))).containsExactly(
                    "rules[0] 'r1': when.amount: unknown check 'greater_than' "
                            + "(checks: equals, one_of, gt, gte, lt, lte, present)");
        }
    }

    // ---- value types of each check -------------------------------------------------------------

    @Nested
    class CheckValueTypes {

        @ParameterizedTest
        @CsvSource(delimiter = '|', value = {
            "{ gt: big }          | gt      | must be a number",
            "{ lte: true }        | lte     | must be a number",
            "{ gte: [1] }         | gte     | must be a number",
            "{ present: 'true' }  | present | must be true or false",
            "{ present: 1 }       | present | must be true or false",
            "{ equals: [a, b] }   | equals  | must be a single text, number or true/false value (use one_of for a list)",
            "{ equals: { a: 1 } } | equals  | must be a single text, number or true/false value (use one_of for a list)",
            "{ one_of: [] }       | one_of  | must be a non-empty list of values",
            "{ one_of: USD }      | one_of  | must be a non-empty list of values",
        })
        void rejectsAValueOfTheWrongType(String checks, String check, String problem) {
            assertThat(problems(when("amount", checks)))
                    .containsExactly("rules[0] 'r1': when.amount." + check + ": " + problem);
        }

        @Test
        void rejectsAListInsideOneOf() {
            assertThat(problems(when("side", "{ one_of: [BUY, [SELL]] }"))).containsExactly(
                    "rules[0] 'r1': when.side.one_of[1]: must be a single text, number or true/false value");
        }
    }

    // ---- checks that contradict each other -----------------------------------------------------

    @Nested
    class Contradictions {

        @Test
        void rejectsEqualsTogetherWithOneOf() {
            assertThat(problems(when("side", "{ equals: BUY, one_of: [BUY, SELL] }")))
                    .containsExactly("rules[0] 'r1': when.side: use either equals or one_of, not both");
        }

        @Test
        void rejectsPresentFalseWithOtherChecks() {
            assertThat(problems(when("memo", "{ present: false, equals: hi }"))).containsExactly(
                    "rules[0] 'r1': when.memo: present: false cannot be combined with other checks "
                            + "(a missing field has no value to check)");
        }

        @Test
        void allowsPresentTrueWithOtherChecks() {
            assertThat(checksOf("memo", "{ present: true, equals: hi }")).hasSize(2);
        }

        @Test
        void rejectsTwoLowerOrTwoUpperLimits() {
            assertThat(problems(when("amount", "{ gt: 1, gte: 2 }")))
                    .containsExactly("rules[0] 'r1': when.amount: use either gt or gte, not both");
            assertThat(problems(when("amount", "{ lt: 9, lte: 8 }")))
                    .containsExactly("rules[0] 'r1': when.amount: use either lt or lte, not both");
        }

        @ParameterizedTest
        @CsvSource(delimiter = '|', value = {
            "{ gt: 10, lt: 5 }   | gt 10 and lt 5",
            "{ gte: 10, lte: 5 } | gte 10 and lte 5",
            "{ gt: 5, lt: 5 }    | gt 5 and lt 5",
            "{ gte: 5, lt: 5 }   | gte 5 and lt 5",
            "{ gt: 5, lte: 5 }   | gt 5 and lte 5",
            "{ lte: 5, gt: 5.0 } | gt 5 and lte 5",
        })
        void rejectsLimitsNoNumberCanMeet(String checks, String described) {
            assertThat(problems(when("amount", checks)))
                    .containsExactly("rules[0] 'r1': when.amount: can never match: no number is " + described);
        }

        @Test
        void allowsLimitsThatMeetAtExactlyOneNumber() {
            assertThat(checksOf("amount", "{ gte: 5, lte: 5 }")).hasSize(2);
        }
    }

    // ---- how problems are reported -------------------------------------------------------------

    @Nested
    class Reporting {

        @Test
        void reportsEveryProblemInTheFileAtOnceInFileOrder() {
            assertThat(problems("""
                    version: 2
                    rules:
                      - id: ok
                        tool: brokerage__get_balance
                        decision: allow
                      - id: second
                        tool: brokerage__transfer
                        decision: maybe
                      - id: third
                        tool: brokerage__transfer
                        decision: allow
                        when:
                          amount: { gt: "0" }
                    """)).containsExactly(
                    "version: must be 1, the only supported version",
                    "rules[1] 'second': decision 'maybe' must be one of allow, require_approval, deny",
                    "rules[2] 'third': when.amount.gt: must be a number (write it without quotes)");
        }

        @Test
        void theMessageNamesTheFileAndListsEachProblem() {
            assertThatThrownBy(() -> parse("version: 1\n"))
                    .isInstanceOf(PolicyException.class)
                    .hasMessage("invalid policy test.yaml:\n  - rules: is required (write 'rules: []' to deny every call)");
        }
    }

    // ---- small builders ------------------------------------------------------------------------

    private static FieldPath path(String dotted) {
        return FieldPath.parse(dotted).orElseThrow();
    }

    private static Scalar.Text text(String value) {
        return new Scalar.Text(value);
    }

    private static Scalar.Num num(String value) {
        return new Scalar.Num(new BigDecimal(value));
    }

    private static Check.Compare compare(Comparison comparison, String limit) {
        return new Check.Compare(comparison, new BigDecimal(limit));
    }
}
