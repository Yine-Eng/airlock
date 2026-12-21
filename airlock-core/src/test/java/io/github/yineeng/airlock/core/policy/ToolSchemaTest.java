package io.github.yineeng.airlock.core.policy;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.policy.ToolSchema.FieldSpec;
import io.github.yineeng.airlock.core.policy.ToolSchema.FieldType;
import java.math.BigDecimal;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

class ToolSchemaTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** Parses JSON the way an MCP tool's input schema arrives: plain maps, lists and values. */
    static Map<String, Object> schema(String json) {
        return JSON.readValue(json, new TypeReference<Map<String, Object>>() { });
    }

    private static Map<FieldPath, FieldSpec> fields(String json) {
        return ToolSchema.fields(schema(json));
    }

    private static FieldPath path(String dotted) {
        return FieldPath.parse(dotted).orElseThrow();
    }

    private static FieldSpec spec(FieldType type, Scalar... allowed) {
        return new FieldSpec(type, List.of(allowed));
    }

    @Test
    void readsEachFieldWithItsTypeInSchemaOrder() {
        // The mock brokerage's place_order schema.
        Map<FieldPath, FieldSpec> fields = fields("""
                {
                  "type": "object",
                  "properties": {
                    "account_id": {"type": "string"},
                    "symbol": {"type": "string", "description": "Ticker symbol, e.g. AAPL"},
                    "side": {"type": "string", "enum": ["BUY", "SELL"]},
                    "quantity": {"type": "integer", "minimum": 1},
                    "limit_price": {"type": "number"},
                    "dry_run": {"type": "boolean"}
                  },
                  "required": ["account_id", "symbol", "side", "quantity"]
                }
                """);

        assertThat(fields).containsExactly(
                Map.entry(path("account_id"), spec(FieldType.STRING)),
                Map.entry(path("symbol"), spec(FieldType.STRING)),
                Map.entry(path("side"), spec(FieldType.STRING, new Scalar.Text("BUY"), new Scalar.Text("SELL"))),
                Map.entry(path("quantity"), spec(FieldType.INTEGER)),
                Map.entry(path("limit_price"), spec(FieldType.NUMBER)),
                Map.entry(path("dry_run"), spec(FieldType.BOOLEAN)));
    }

    @Test
    void listsNestedObjectFieldsUnderDottedPaths() {
        // The mock brokerage's update_account schema.
        Map<FieldPath, FieldSpec> fields = fields("""
                {
                  "type": "object",
                  "properties": {
                    "account_id": {"type": "string"},
                    "fields": {
                      "type": "object",
                      "properties": {
                        "email": {"type": "string"},
                        "phone": {"type": "string"},
                        "address": {"type": "string"}
                      }
                    }
                  }
                }
                """);

        assertThat(fields.keySet()).extracting(FieldPath::toString)
                .containsExactly("account_id", "fields", "fields.email", "fields.phone", "fields.address");
        assertThat(fields.get(path("fields")).type()).isEqualTo(FieldType.OBJECT);
        assertThat(fields.get(path("fields.email")).type()).isEqualTo(FieldType.STRING);
    }

    @Test
    void readsEnumNumbersAndBooleansAsScalars() {
        Map<FieldPath, FieldSpec> fields = fields("""
                {"properties": {
                  "level": {"type": "number", "enum": [1, 2.50]},
                  "flag": {"type": "boolean", "enum": [true]}
                }}
                """);

        // 2.50 becomes 2.5, so a rule written as 2.5 matches it.
        assertThat(fields.get(path("level")).allowedValues())
                .containsExactly(new Scalar.Num(BigDecimal.ONE), new Scalar.Num(new BigDecimal("2.5")));
        assertThat(fields.get(path("flag")).allowedValues()).containsExactly(new Scalar.Bool(true));
    }

    @Test
    void dropsEnumEntriesARuleCouldNeverWrite() {
        Map<FieldPath, FieldSpec> fields = fields("""
                {"properties": {"mode": {"type": "string", "enum": ["fast", null, ["x"], {"a": 1}]}}}
                """);

        assertThat(fields.get(path("mode")).allowedValues()).containsExactly(new Scalar.Text("fast"));
    }

    @Test
    void marksFieldsWithoutOneDeclaredTypeAsUntyped() {
        Map<FieldPath, FieldSpec> fields = fields("""
                {"properties": {
                  "nullable": {"type": ["number", "null"]},
                  "either": {"anyOf": [{"type": "string"}, {"type": "number"}]},
                  "anything": {},
                  "only_null": {"type": "null"},
                  "made_up": {"type": "decimal"}
                }}
                """);

        assertThat(fields.values()).extracting(FieldSpec::type).containsOnly(FieldType.UNTYPED);
        assertThat(fields).hasSize(5);
    }

    @Test
    void doesNotListFieldsInsideLists() {
        // Items of a list have no single path: "orders.amount" would be ambiguous.
        Map<FieldPath, FieldSpec> fields = fields("""
                {"properties": {"orders": {"type": "array",
                  "items": {"type": "object", "properties": {"amount": {"type": "number"}}}}}}
                """);

        assertThat(fields).containsOnlyKeys(path("orders"));
        assertThat(fields.get(path("orders")).type()).isEqualTo(FieldType.ARRAY);
    }

    @Test
    void skipsFieldNamesARuleCannotWrite() {
        Map<FieldPath, FieldSpec> fields = fields("""
                {"properties": {
                  "a.b": {"type": "string"},
                  "has space": {"type": "string"},
                  "fine_name": {"type": "string"}
                }}
                """);

        assertThat(fields).containsOnlyKeys(path("fine_name"));
    }

    @Test
    void aFieldNamedWithADotIsNotMistakenForANestedField() {
        // The top-level field "a.b" and the field "b" inside object "a" are different fields. Only
        // the nested one can be written in a rule, and it must keep its own type.
        Map<FieldPath, FieldSpec> fields = fields("""
                {"properties": {
                  "a.b": {"type": "string"},
                  "a": {"type": "object", "properties": {"b": {"type": "number"}}}
                }}
                """);

        assertThat(fields).containsOnlyKeys(path("a"), path("a.b"));
        assertThat(fields.get(path("a.b")).type()).isEqualTo(FieldType.NUMBER);
    }

    @Test
    void ignoresMalformedSchemaParts() {
        assertThat(fields("{\"type\": \"object\"}")).isEmpty();
        assertThat(fields("{\"properties\": [\"amount\"]}")).isEmpty();
        assertThat(fields("{\"properties\": {\"amount\": \"number\", \"ok\": {\"type\": \"number\"}}}"))
                .containsOnlyKeys(path("ok"));
    }

    @Test
    void stopsListingFieldsBelowTheDepthLimit() {
        Map<FieldPath, FieldSpec> fields = ToolSchema.fields(nested(ToolSchema.MAX_DEPTH + 5));

        int deepest = fields.keySet().stream().mapToInt(p -> p.segments().size()).max().orElseThrow();
        assertThat(deepest).isEqualTo(ToolSchema.MAX_DEPTH);
        assertThat(fields).hasSize(ToolSchema.MAX_DEPTH);
    }

    @Test
    void survivesAHostileDeeplyNestedSchema() {
        // Without the depth limit, this would overflow the stack and crash airlock at startup.
        assertThat(ToolSchema.fields(nested(100_000))).hasSize(ToolSchema.MAX_DEPTH);
    }

    /** {"properties": {"n": {"type": "object", "properties": {"n": ...}}}}, levels deep. */
    private static Map<String, Object> nested(int levels) {
        Map<String, Object> inner = new HashMap<>(Map.of("type", "object"));
        for (int i = 0; i < levels; i++) {
            inner = new HashMap<>(Map.of("type", "object", "properties", Map.of("n", inner)));
        }
        return inner;
    }
}
