package io.github.yineeng.airlock.core.policy;

import io.github.yineeng.airlock.core.policy.Rule.FieldCondition;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Decides what happens to a tool call: allow, require approval or deny.
 *
 * <p>The rules, in the order they are applied:
 * <ol>
 *   <li><b>Wrong type or null denies the call.</b> If any rule for the tool checks a field and the
 *       call has a value there that the check cannot read (text where a number belongs, a
 *       {@code null}, an object), the call is denied. Nothing is converted or guessed.</li>
 *   <li><b>A missing field counts against the caller.</b> For an allow rule, a check on a missing
 *       field fails. For a deny or approval rule, it is assumed to pass. Leaving a field out can
 *       therefore never avoid a restriction. ({@code present} checks are never "missing": they
 *       test exactly that.)</li>
 *   <li><b>The strictest matching rule wins:</b> deny over approval over allow. Rule order in the
 *       file never changes the decision.</li>
 *   <li><b>No matching rule means deny.</b></li>
 *   <li><b>Any unexpected error means deny.</b> {@link #evaluate} never throws.</li>
 * </ol>
 */
public final class PolicyEngine {

    private final Map<String, List<Rule>> rulesByTool;

    /** @param policy a policy that has passed {@link PolicyLoader} and {@link PolicyToolCheck} */
    public PolicyEngine(Policy policy) {
        Map<String, List<Rule>> byTool = new LinkedHashMap<>();
        for (Rule rule : policy.rules()) {
            byTool.computeIfAbsent(rule.tool(), t -> new ArrayList<>()).add(rule);
        }
        byTool.replaceAll((tool, rules) -> List.copyOf(rules));
        this.rulesByTool = Map.copyOf(byTool);
    }

    /** Decides on one call. Never throws: any unexpected failure is a deny. */
    public Evaluation evaluate(ToolCall call) {
        try {
            return decide(call);
        } catch (UnreadableValue e) {
            return new Evaluation(Decision.DENY, List.of(e.ruleId), e.getMessage());
        } catch (RuntimeException e) {
            return new Evaluation(Decision.DENY, List.of(),
                    "denied because checking the call failed unexpectedly (" + e.getClass().getSimpleName() + ")");
        }
    }

    private Evaluation decide(ToolCall call) {
        List<Rule> rules = rulesByTool.getOrDefault(call.tool(), List.of());

        // Every rule is applied, even after an early match, so a wrong-type value anywhere is found.
        Map<Rule, RuleResult> matched = new LinkedHashMap<>();
        for (Rule rule : rules) {
            RuleResult result = apply(rule, call.arguments());
            boolean matches = rule.decision() == Decision.ALLOW
                    ? result.truth() == Truth.TRUE
                    : result.truth() != Truth.FALSE; // TRUE, or UNKNOWN because a field was missing
            if (matches) {
                matched.put(rule, result);
            }
        }

        if (matched.isEmpty()) {
            return new Evaluation(Decision.DENY, List.of(), "denied because no rule allows this call");
        }
        Decision strictest = matched.keySet().stream().map(Rule::decision).max(Comparator.naturalOrder()).orElseThrow();
        List<String> ids = new ArrayList<>();
        List<String> assumptions = new ArrayList<>();
        matched.forEach((rule, result) -> {
            if (rule.decision() == strictest) {
                ids.add(rule.id());
                if (result.truth() == Truth.UNKNOWN) {
                    assumptions.add("rule " + rule.id() + " was assumed to apply because "
                            + String.join(", ", result.missingFields()) + " was missing");
                }
            }
        });
        return new Evaluation(strictest, ids, describe(strictest, ids, assumptions));
    }

    private static String describe(Decision decision, List<String> ids, List<String> assumptions) {
        String verb = switch (decision) {
            case ALLOW -> "allowed";
            case REQUIRE_APPROVAL -> "approval required";
            case DENY -> "denied";
        };
        String rules = (ids.size() == 1 ? "rule " : "rules ") + String.join(", ", ids);
        String reason = verb + " by " + rules;
        return assumptions.isEmpty() ? reason : reason + " (" + String.join("; ", assumptions) + ")";
    }

    // ---- applying one rule ---------------------------------------------------------------------

    /** Three-valued result: UNKNOWN means "depends on a field that is missing". */
    private enum Truth { TRUE, UNKNOWN, FALSE }

    private record RuleResult(Truth truth, List<String> missingFields) {
    }

    private static RuleResult apply(Rule rule, Map<String, Object> arguments) {
        Truth truth = Truth.TRUE;
        List<String> missing = new ArrayList<>();
        for (FieldCondition condition : rule.when()) {
            Lookup found = lookup(condition.field(), arguments);
            for (Check check : condition.checks()) {
                Truth t = test(check, found, condition.field(), rule.id());
                if (t == Truth.UNKNOWN && !missing.contains(condition.field().toString())) {
                    missing.add(condition.field().toString());
                }
                truth = and(truth, t);
            }
        }
        return new RuleResult(truth, missing);
    }

    /** AND with three values: any FALSE wins, then any UNKNOWN, else TRUE. */
    private static Truth and(Truth a, Truth b) {
        if (a == Truth.FALSE || b == Truth.FALSE) {
            return Truth.FALSE;
        }
        return a == Truth.UNKNOWN || b == Truth.UNKNOWN ? Truth.UNKNOWN : Truth.TRUE;
    }

    private static Truth test(Check check, Lookup found, FieldPath field, String ruleId) {
        if (found instanceof Lookup.Unreadable u) {
            throw new UnreadableValue(ruleId, "denied because " + u.reason() + ", which rule " + ruleId + " cannot check");
        }
        if (check instanceof Check.Present present) {
            boolean isThere = found instanceof Lookup.Found;
            return isThere == present.expected() ? Truth.TRUE : Truth.FALSE;
        }
        if (!(found instanceof Lookup.Found(Object raw))) {
            return Truth.UNKNOWN; // missing, and this check needs a value
        }
        Scalar actual = toScalar(raw);
        if (actual == null) {
            throw unreadable(ruleId, field, raw, "a single value");
        }
        return switch (check) {
            case Check.Equals equals -> {
                requireKind(actual, equals.value(), ruleId, field, raw);
                yield truth(actual.equals(equals.value()));
            }
            case Check.OneOf oneOf -> {
                if (oneOf.values().stream().noneMatch(v -> v.getClass() == actual.getClass())) {
                    throw unreadable(ruleId, field, raw, kindOf(oneOf.values().get(0)));
                }
                yield truth(oneOf.values().contains(actual));
            }
            case Check.Compare compare -> {
                if (!(actual instanceof Scalar.Num(BigDecimal number))) {
                    throw unreadable(ruleId, field, raw, "a number");
                }
                int order = number.compareTo(compare.limit());
                yield truth(switch (compare.comparison()) {
                    case GT -> order > 0;
                    case GTE -> order >= 0;
                    case LT -> order < 0;
                    case LTE -> order <= 0;
                });
            }
            // Java needs every kind of check listed here; present was already answered above.
            case Check.Present present -> throw new IllegalStateException("present is handled before this switch");
        };
    }

    private static Truth truth(boolean b) {
        return b ? Truth.TRUE : Truth.FALSE;
    }

    private static void requireKind(Scalar actual, Scalar expected, String ruleId, FieldPath field, Object raw) {
        if (actual.getClass() != expected.getClass()) {
            throw unreadable(ruleId, field, raw, kindOf(expected));
        }
    }

    // ---- reading argument values ---------------------------------------------------------------

    /** What is at a field path in the arguments. */
    private sealed interface Lookup {
        record Found(Object value) implements Lookup {
        }

        record Missing() implements Lookup {
        }

        /** There is something, but it cannot be checked: null, or a non-object on the way down. */
        record Unreadable(String reason) implements Lookup {
        }
    }

    private static Lookup lookup(FieldPath path, Map<String, Object> arguments) {
        Map<?, ?> current = arguments;
        List<String> segments = path.segments();
        for (int i = 0; i < segments.size(); i++) {
            String name = String.join(".", segments.subList(0, i + 1));
            if (!current.containsKey(segments.get(i))) {
                return new Lookup.Missing();
            }
            Object value = current.get(segments.get(i));
            if (value == null) {
                return new Lookup.Unreadable(name + " is null");
            }
            if (i == segments.size() - 1) {
                return new Lookup.Found(value);
            }
            if (!(value instanceof Map<?, ?> next)) {
                return new Lookup.Unreadable(name + " is " + describeRaw(value) + ", not an object");
            }
            current = next;
        }
        throw new IllegalStateException("a field path is never empty");
    }

    /** A JSON value as a Scalar, or null if it is an object or a list. Never guesses: "5" stays text. */
    private static Scalar toScalar(Object raw) {
        if (raw instanceof String s) {
            return new Scalar.Text(s);
        }
        if (raw instanceof Boolean b) {
            return new Scalar.Bool(b);
        }
        if (raw instanceof Number n) {
            if ((n instanceof Double d && !Double.isFinite(d)) || (n instanceof Float f && !Float.isFinite(f))) {
                return null; // NaN and infinity are not numbers a rule can compare
            }
            // Through toString, so a Double keeps the digits it was parsed from.
            return new Scalar.Num(new BigDecimal(n.toString()));
        }
        return null;
    }

    private static String kindOf(Scalar s) {
        return switch (s) {
            case Scalar.Text t -> "text";
            case Scalar.Num n -> "a number";
            case Scalar.Bool b -> "true/false";
        };
    }

    private static String describeRaw(Object raw) {
        if (raw instanceof Map<?, ?>) {
            return "an object";
        }
        if (raw instanceof List<?>) {
            return "a list";
        }
        Scalar s = toScalar(raw);
        return s == null ? "not a usable value" : kindOf(s);
    }

    private static UnreadableValue unreadable(String ruleId, FieldPath field, Object raw, String expected) {
        return new UnreadableValue(ruleId, "denied because " + field + " is " + describeRaw(raw)
                + " but rule " + ruleId + " checks it as " + expected);
    }

    /** A value a rule cannot check. Caught in {@link #evaluate}, where it becomes a deny. */
    private static final class UnreadableValue extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final String ruleId;

        UnreadableValue(String ruleId, String message) {
            super(message, null, false, false); // no stack trace: this is an expected outcome
            this.ruleId = ruleId;
        }
    }
}
