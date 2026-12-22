package io.github.yineeng.airlock.core.policy;

import io.github.yineeng.airlock.core.policy.Check.Comparison;
import io.github.yineeng.airlock.core.policy.Rule.FieldCondition;
import java.io.IOException;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Reads a policy file and checks everything that can be checked without knowing the tools:
 * unknown keys, missing fields, wrong value types and rules that can never match. Mistakes are
 * collected, and all of them are reported together in one {@link PolicyException}.
 *
 * <p>Checks against the actual tools (does the tool exist, does it have that field) happen in a
 * later step, once the upstream tool list is known.
 *
 * <p>The file is read into a tree and every value's type is checked by hand, rather than letting
 * a library map it onto Java objects. Libraries helpfully convert {@code "1000"} into the number
 * 1000; in a security policy, that guess is a bug.
 */
public final class PolicyLoader {

    public static final int SUPPORTED_VERSION = 1;

    /** Lowercase letters, digits and hyphens, starting with a letter or digit; at most 64. */
    private static final Pattern RULE_ID = Pattern.compile("[a-z0-9][a-z0-9-]{0,63}");

    private static final Set<String> TOP_LEVEL_KEYS = Set.of("version", "rules");
    private static final Set<String> RULE_KEYS = Set.of("id", "tool", "decision", "when");
    private static final String CHECK_NAMES = "equals, one_of, gt, gte, lt, lte, present";

    private static final YAMLMapper YAML = YAMLMapper.builder()
            // The same key twice in one mapping is an error, never "last one wins".
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            // Decimals are read exactly (0.1 stays 0.1), never through a binary double.
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            // A second YAML document after "---" is an error, not silently ignored.
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private PolicyLoader() {
    }

    /** Reads and checks a policy file. */
    public static Policy load(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new PolicyException("policy file not found: " + path);
        }
        String text;
        try {
            text = Files.readString(path);
        } catch (IOException e) {
            throw new PolicyException("cannot read policy file " + path + ": " + e.getMessage(), e);
        }
        return parse(text, path.toString());
    }

    /**
     * Reads and checks policy text.
     *
     * @param source where the text came from, used in error messages
     */
    public static Policy parse(String yaml, String source) {
        JsonNode root;
        try {
            root = YAML.readTree(yaml);
        } catch (JacksonException e) {
            throw new PolicyException("cannot parse policy " + source + ": " + e.getOriginalMessage(), e);
        }
        List<String> problems = new ArrayList<>();
        Policy policy = readPolicy(root, problems);
        if (!problems.isEmpty()) {
            throw new PolicyException(source, problems);
        }
        return policy;
    }

    private static Policy readPolicy(JsonNode root, List<String> problems) {
        if (root == null || root.isMissingNode() || root.isNull()) {
            problems.add("the file is empty");
            return null;
        }
        if (!root.isObject()) {
            problems.add("the file must be a mapping with 'version' and 'rules'");
            return null;
        }
        rejectUnknownKeys(root, TOP_LEVEL_KEYS, "", problems);

        JsonNode version = root.get("version");
        if (version == null) {
            problems.add("version: is required (use version: " + SUPPORTED_VERSION + ")");
        } else if (!version.isIntegralNumber() || !version.bigIntegerValue().equals(BigInteger.valueOf(SUPPORTED_VERSION))) {
            problems.add("version: must be " + SUPPORTED_VERSION + ", the only supported version");
        }

        JsonNode rulesNode = root.get("rules");
        List<Rule> rules = new ArrayList<>();
        if (rulesNode == null) {
            // An empty list is allowed (it denies everything), but a missing key is more likely a typo.
            problems.add("rules: is required (write 'rules: []' to deny every call)");
        } else if (!rulesNode.isArray()) {
            problems.add("rules: must be a list");
        } else {
            for (int i = 0; i < rulesNode.size(); i++) {
                Rule rule = readRule(rulesNode.get(i), "rules[" + i + "]", problems);
                if (rule != null) {
                    rules.add(rule);
                }
            }
            rejectDuplicateIds(rulesNode, problems);
        }
        return problems.isEmpty() ? new Policy(SUPPORTED_VERSION, rules) : null;
    }

    /** Returns the rule, or null if it has any mistake (which is then recorded in problems). */
    private static Rule readRule(JsonNode node, String at, List<String> problems) {
        if (!node.isObject()) {
            problems.add(at + ": must be a mapping with id, tool and decision");
            return null;
        }
        int before = problems.size();

        // Name the rule in later messages once its id is known: "rules[2] 'big-transfers'".
        String id = requiredText(node, "id", at, problems);
        if (id != null && !RULE_ID.matcher(id).matches()) {
            problems.add(at + ": id '" + id + "' must use lowercase letters, digits and hyphens (max 64)");
            id = null;
        }
        String where = id == null ? at : at + " '" + id + "'";

        rejectUnknownKeys(node, RULE_KEYS, where + ": ", problems);
        String tool = requiredText(node, "tool", where, problems);

        Decision decision = null;
        String decisionName = requiredText(node, "decision", where, problems);
        if (decisionName != null) {
            decision = Decision.fromPolicyName(decisionName).orElse(null);
            if (decision == null) {
                problems.add(where + ": decision '" + decisionName + "' must be one of " + Decision.policyNames());
            }
        }

        List<FieldCondition> when = readWhen(node.get("when"), where, problems);

        if (problems.size() > before) {
            return null;
        }
        return new Rule(id, tool, decision, when);
    }

    private static List<FieldCondition> readWhen(JsonNode when, String where, List<String> problems) {
        List<FieldCondition> conditions = new ArrayList<>();
        if (when == null) {
            return conditions; // No conditions: the rule matches every call to its tool.
        }
        if (!when.isObject() || when.isEmpty()) {
            problems.add(where + ": when: must be a non-empty mapping of field to checks (leave 'when' out to match every call)");
            return conditions;
        }
        for (Map.Entry<String, JsonNode> entry : when.properties()) {
            String at = where + ": when." + entry.getKey();
            Optional<FieldPath> path = FieldPath.parse(entry.getKey());
            if (path.isEmpty()) {
                problems.add(at + ": is not a valid field path (use names like amount or fields.email)");
                continue;
            }
            List<Check> checks = readChecks(entry.getValue(), at, problems);
            if (!checks.isEmpty()) {
                conditions.add(new FieldCondition(path.get(), checks));
            }
        }
        return conditions;
    }

    private static List<Check> readChecks(JsonNode node, String at, List<String> problems) {
        if (!node.isObject() || node.isEmpty()) {
            problems.add(at + ": must be a non-empty mapping of checks, e.g. { gt: 0 } (checks: " + CHECK_NAMES + ")");
            return List.of();
        }
        int before = problems.size();
        List<Check> checks = new ArrayList<>();
        for (Map.Entry<String, JsonNode> entry : node.properties()) {
            String name = entry.getKey();
            JsonNode value = entry.getValue();
            String here = at + "." + name;
            switch (name) {
                case "equals" -> scalar(value).ifPresentOrElse(
                        s -> checks.add(new Check.Equals(s)),
                        () -> problems.add(here + ": must be a single text, number or true/false value (use one_of for a list)"));
                case "one_of" -> readOneOf(value, here, problems).ifPresent(checks::add);
                case "gt", "gte", "lt", "lte" -> {
                    Comparison comparison = Comparison.valueOf(name.toUpperCase(Locale.ROOT));
                    exactNumber(value).ifPresentOrElse(
                            n -> checks.add(new Check.Compare(comparison, n)),
                            () -> problems.add(here + ": must be a number" + quotedNumberHint(value)));
                }
                case "present" -> {
                    if (value.isBoolean()) {
                        checks.add(new Check.Present(value.booleanValue()));
                    } else {
                        problems.add(here + ": must be true or false");
                    }
                }
                default -> problems.add(at + ": unknown check '" + name + "' (checks: " + CHECK_NAMES + ")");
            }
        }
        if (problems.size() > before) {
            return List.of();
        }
        rejectContradictions(checks, at, problems);
        return problems.size() > before ? List.of() : checks;
    }

    private static Optional<Check> readOneOf(JsonNode value, String here, List<String> problems) {
        if (!value.isArray() || value.isEmpty()) {
            problems.add(here + ": must be a non-empty list of values");
            return Optional.empty();
        }
        List<Scalar> values = new ArrayList<>();
        for (int i = 0; i < value.size(); i++) {
            Optional<Scalar> s = scalar(value.get(i));
            if (s.isEmpty()) {
                problems.add(here + "[" + i + "]: must be a single text, number or true/false value");
                return Optional.empty();
            }
            values.add(s.get());
        }
        return Optional.of(new Check.OneOf(values));
    }

    /**
     * Rejects combinations of checks that are redundant or can never pass. A rule that can never
     * match is almost always a typo, and a silent one: it just never fires.
     */
    private static void rejectContradictions(List<Check> checks, String at, List<String> problems) {
        boolean hasEquals = checks.stream().anyMatch(c -> c instanceof Check.Equals);
        boolean hasOneOf = checks.stream().anyMatch(c -> c instanceof Check.OneOf);
        if (hasEquals && hasOneOf) {
            problems.add(at + ": use either equals or one_of, not both");
        }
        if (checks.contains(new Check.Present(false)) && checks.size() > 1) {
            problems.add(at + ": present: false cannot be combined with other checks (a missing field has no value to check)");
        }

        List<Check.Compare> lower = compares(checks, true);
        List<Check.Compare> upper = compares(checks, false);
        if (lower.size() > 1) {
            problems.add(at + ": use either gt or gte, not both");
        }
        if (upper.size() > 1) {
            problems.add(at + ": use either lt or lte, not both");
        }
        if (lower.size() == 1 && upper.size() == 1) {
            Check.Compare lo = lower.get(0);
            Check.Compare hi = upper.get(0);
            int order = lo.limit().compareTo(hi.limit());
            boolean impossible = order > 0 || (order == 0 && (lo.comparison().isExclusive() || hi.comparison().isExclusive()));
            if (impossible) {
                problems.add(at + ": can never match: no number is " + describe(lo) + " and " + describe(hi));
            }
        }
    }

    private static List<Check.Compare> compares(List<Check> checks, boolean lowerBound) {
        return checks.stream()
                .filter(c -> c instanceof Check.Compare cmp && cmp.comparison().isLowerBound() == lowerBound)
                .map(c -> (Check.Compare) c)
                .toList();
    }

    private static String describe(Check.Compare c) {
        return c.comparison().policyName() + " " + c.limit().toPlainString();
    }

    /** A text, finite number or boolean. Null, lists and mappings are not scalars. */
    private static Optional<Scalar> scalar(JsonNode node) {
        if (node.isString()) {
            return Optional.of(new Scalar.Text(node.stringValue()));
        }
        if (node.isBoolean()) {
            return Optional.of(new Scalar.Bool(node.booleanValue()));
        }
        return exactNumber(node).map(Scalar.Num::new);
    }

    /**
     * The node's exact value if it is a number.
     *
     * <p>Not-a-number and infinity never get here: with USE_BIG_DECIMAL_FOR_FLOATS, the YAML
     * reader rejects {@code .nan} and {@code .inf} as a parse error, because they have no exact
     * decimal value.
     */
    private static Optional<BigDecimal> exactNumber(JsonNode node) {
        return node.isNumber() ? Optional.of(node.decimalValue()) : Optional.empty();
    }

    /** Extra advice when someone writes a number in quotes, e.g. gt: "1000". */
    private static String quotedNumberHint(JsonNode value) {
        if (value.isString()) {
            try {
                new BigDecimal(value.stringValue().trim());
                return " (write it without quotes)";
            } catch (NumberFormatException e) {
                return "";
            }
        }
        return "";
    }

    private static String requiredText(JsonNode node, String key, String where, List<String> problems) {
        JsonNode value = node.get(key);
        if (value == null) {
            problems.add(where + ": " + key + ": is required");
            return null;
        }
        if (!value.isString() || value.stringValue().isBlank()) {
            problems.add(where + ": " + key + ": must be non-empty text");
            return null;
        }
        return value.stringValue();
    }

    private static void rejectUnknownKeys(JsonNode node, Set<String> allowed, String prefix, List<String> problems) {
        for (String key : node.propertyNames()) {
            if (!allowed.contains(key)) {
                String expected = allowed.stream().sorted().collect(Collectors.joining(", "));
                problems.add(prefix + "unknown key '" + key + "' (expected: " + expected + ")");
            }
        }
    }

    private static void rejectDuplicateIds(JsonNode rulesNode, List<String> problems) {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < rulesNode.size(); i++) {
            JsonNode id = rulesNode.get(i).get("id");
            if (id != null && id.isString() && !seen.add(id.stringValue())) {
                problems.add("rules[" + i + "]: duplicate rule id '" + id.stringValue() + "'");
            }
        }
    }
}
