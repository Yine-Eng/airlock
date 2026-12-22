package io.github.yineeng.airlock.core.policy;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Reads a tool's input schema (the JSON Schema an MCP tool publishes, as plain Java maps and
 * lists) into the fields a policy rule can refer to.
 *
 * <p>This only reads what the schema says. It is deliberately conservative: anything it does not
 * understand (a list of types, {@code anyOf}, {@code $ref}) is either left out or marked
 * {@link FieldType#UNTYPED}, so a rule cannot claim more about a field than the schema promises.
 */
public final class ToolSchema {

    /**
     * Fields nested deeper than this are not listed. A schema comes from an upstream server, and a
     * hostile one could nest thousands of levels to crash the reader.
     */
    static final int MAX_DEPTH = 16;

    /** A field's type, as its schema declares it. */
    public enum FieldType {
        STRING("text"),
        NUMBER("a number"),
        INTEGER("a whole number"),
        BOOLEAN("true/false"),
        OBJECT("an object"),
        ARRAY("a list"),
        /** No single type: missing, a list such as ["number", "null"], or anyOf/oneOf. */
        UNTYPED("of no single declared type");

        private final String description;

        FieldType(String description) {
            this.description = description;
        }

        /** For messages: "amount is a number". */
        public String description() {
            return description;
        }
    }

    /**
     * What the schema says about one field.
     *
     * @param type the declared type
     * @param allowedValues the values listed under {@code enum}; empty means any value of the type
     */
    public record FieldSpec(FieldType type, List<Scalar> allowedValues) {
        public FieldSpec {
            allowedValues = List.copyOf(allowedValues);
        }
    }

    private ToolSchema() {
    }

    /**
     * Lists every field a rule could refer to, in schema order, with nested object fields under
     * dotted paths: {@code fields}, {@code fields.email}, ...
     *
     * @param inputSchema the tool's input schema as parsed JSON (maps, lists, strings, numbers)
     */
    public static Map<FieldPath, FieldSpec> fields(Map<String, Object> inputSchema) {
        Map<FieldPath, FieldSpec> fields = new LinkedHashMap<>();
        collect(inputSchema, List.of(), fields);
        return fields;
    }

    private static void collect(Map<?, ?> schema, List<String> prefix, Map<FieldPath, FieldSpec> out) {
        if (prefix.size() >= MAX_DEPTH || !(schema.get("properties") instanceof Map<?, ?> properties)) {
            return;
        }
        for (Map.Entry<?, ?> property : properties.entrySet()) {
            // A field name a rule cannot write is skipped: no rule can refer to it anyway. A name
            // containing a dot matters most: "a.b" must not be mistaken for field b inside field a.
            if (!(property.getKey() instanceof String name) || !FieldPath.isValidSegment(name)
                    || !(property.getValue() instanceof Map<?, ?> fieldSchema)) {
                continue;
            }
            List<String> path = new ArrayList<>(prefix);
            path.add(name);
            FieldType type = typeOf(fieldSchema);
            out.put(new FieldPath(path), new FieldSpec(type, allowedValues(fieldSchema)));
            if (type == FieldType.OBJECT) {
                collect(fieldSchema, path, out);
            }
        }
    }

    private static FieldType typeOf(Map<?, ?> fieldSchema) {
        if (!(fieldSchema.get("type") instanceof String type)) {
            return FieldType.UNTYPED;
        }
        return switch (type) {
            case "string" -> FieldType.STRING;
            case "number" -> FieldType.NUMBER;
            case "integer" -> FieldType.INTEGER;
            case "boolean" -> FieldType.BOOLEAN;
            case "object" -> FieldType.OBJECT;
            case "array" -> FieldType.ARRAY;
            default -> FieldType.UNTYPED; // "null" or anything unexpected
        };
    }

    /**
     * The scalar values listed under {@code enum}. Entries a rule could never write (null, lists,
     * objects) are dropped.
     */
    private static List<Scalar> allowedValues(Map<?, ?> fieldSchema) {
        if (!(fieldSchema.get("enum") instanceof List<?> values)) {
            return List.of();
        }
        List<Scalar> allowed = new ArrayList<>();
        for (Object value : values) {
            toScalar(value).ifPresent(allowed::add);
        }
        return allowed;
    }

    private static Optional<Scalar> toScalar(Object value) {
        if (value instanceof String s) {
            return Optional.of(new Scalar.Text(s));
        }
        if (value instanceof Boolean b) {
            return Optional.of(new Scalar.Bool(b));
        }
        if (value instanceof Number n) {
            try {
                // Through toString, so a Double keeps the digits it was written with.
                return Optional.of(new Scalar.Num(new BigDecimal(n.toString())));
            } catch (NumberFormatException e) {
                return Optional.empty(); // NaN or Infinity
            }
        }
        return Optional.empty();
    }
}
