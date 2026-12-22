package io.github.yineeng.airlock.core.policy;

import io.github.yineeng.airlock.core.policy.Rule.FieldCondition;
import io.github.yineeng.airlock.core.policy.ToolSchema.FieldSpec;
import io.github.yineeng.airlock.core.policy.ToolSchema.FieldType;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Checks a loaded policy against the tools the upstream servers actually offer, at startup.
 *
 * <p>This catches the mistakes that make a rule silently never fire: a misspelled tool or field,
 * a number check on a text field, or a value the tool would never accept. Such a rule looks
 * correct when read, so it must stop airlock from starting rather than be quietly ignored.
 */
public final class PolicyToolCheck {

    private PolicyToolCheck() {
    }

    /**
     * Throws a {@link PolicyException} listing every problem found, or returns normally if there
     * are none.
     *
     * @param policy a policy that {@link PolicyLoader} accepted
     * @param toolSchemas every exposed tool name (e.g. {@code brokerage__transfer}) mapped to its
     *     input schema, as parsed JSON
     * @param source where the policy came from, used in the error message
     */
    public static void check(Policy policy, Map<String, Map<String, Object>> toolSchemas, String source) {
        check(policy, toolSchemas, "offered by any upstream", source);
    }

    /**
     * As {@link #check(Policy, Map, String)}, saying where the known tools came from when a rule
     * names one that is not among them.
     *
     * @param toolsOrigin completes "tool 'x' is not ...", e.g. {@code "in airlock.lock"}
     */
    public static void check(Policy policy, Map<String, Map<String, Object>> toolSchemas, String toolsOrigin,
            String source) {
        List<String> problems = new ArrayList<>();
        List<Rule> rules = policy.rules();
        for (int i = 0; i < rules.size(); i++) {
            Rule rule = rules.get(i);
            String where = "rules[" + i + "] '" + rule.id() + "'";
            Map<String, Object> schema = toolSchemas.get(rule.tool());
            if (schema == null) {
                problems.add(where + ": tool '" + rule.tool() + "' is not " + toolsOrigin);
                continue;
            }
            Map<FieldPath, FieldSpec> fields = ToolSchema.fields(schema);
            for (FieldCondition condition : rule.when()) {
                checkCondition(rule.tool(), condition, fields, where + ": when." + condition.field(), problems);
            }
        }
        if (!problems.isEmpty()) {
            throw new PolicyException(source, problems);
        }
    }

    private static void checkCondition(String tool, FieldCondition condition, Map<FieldPath, FieldSpec> fields,
            String at, List<String> problems) {
        FieldPath field = condition.field();
        FieldSpec spec = fields.get(field);
        if (spec == null) {
            String known = fields.keySet().stream().map(FieldPath::toString).sorted().collect(Collectors.joining(", "));
            problems.add(at + ": " + tool + " has no field '" + field + "' (fields: "
                    + (known.isEmpty() ? "none" : known) + ")");
            return;
        }
        for (Check check : condition.checks()) {
            switch (check) {
                case Check.Present present -> {
                    // Any field can be checked for presence.
                }
                case Check.Compare compare -> {
                    if (spec.type() != FieldType.NUMBER && spec.type() != FieldType.INTEGER) {
                        problems.add(at + "." + compare.comparison().policyName() + ": " + field + " is "
                                + spec.type().description() + "; gt, gte, lt and lte need a number field");
                    }
                }
                case Check.Equals equals -> checkValue(equals.value(), field, spec, at + ".equals", problems);
                case Check.OneOf oneOf -> {
                    for (int i = 0; i < oneOf.values().size(); i++) {
                        checkValue(oneOf.values().get(i), field, spec, at + ".one_of[" + i + "]", problems);
                    }
                }
            }
        }
    }

    /** Checks one value written under equals or one_of against the field's type and allowed values. */
    private static void checkValue(Scalar value, FieldPath field, FieldSpec spec, String at, List<String> problems) {
        FieldType type = spec.type();
        if (type == FieldType.OBJECT || type == FieldType.ARRAY || type == FieldType.UNTYPED) {
            problems.add(at + ": " + field + " is " + type.description() + "; only present can check it");
            return;
        }
        boolean fits = switch (value) {
            case Scalar.Text t -> type == FieldType.STRING;
            case Scalar.Bool b -> type == FieldType.BOOLEAN;
            case Scalar.Num n -> type == FieldType.NUMBER || (type == FieldType.INTEGER && isWhole(n.value()));
        };
        if (!fits) {
            String kind = value instanceof Scalar.Num && type == FieldType.INTEGER ? "not a whole number" : kindOf(value);
            problems.add(at + ": " + value + " is " + kind + ", but " + field + " is " + type.description());
            return;
        }
        if (!spec.allowedValues().isEmpty() && !spec.allowedValues().contains(value)) {
            String allowed = spec.allowedValues().stream().map(Scalar::toString).collect(Collectors.joining(", "));
            problems.add(at + ": " + value + " is not an allowed value of " + field + " (allowed: " + allowed + ")");
        }
    }

    private static boolean isWhole(BigDecimal n) {
        // Num values have no trailing zeros, so a whole number has scale 0 or less (1E+3 has -3).
        return n.scale() <= 0;
    }

    private static String kindOf(Scalar value) {
        return switch (value) {
            case Scalar.Text t -> "text";
            case Scalar.Bool b -> "true/false";
            case Scalar.Num n -> "a number";
        };
    }
}
