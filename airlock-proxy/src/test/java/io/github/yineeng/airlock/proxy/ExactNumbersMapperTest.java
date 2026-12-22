package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;

import io.modelcontextprotocol.json.McpJsonMapper;
import io.modelcontextprotocol.spec.McpSchema;
import java.io.IOException;
import java.math.BigDecimal;
import org.junit.jupiter.api.Test;

class ExactNumbersMapperTest {

    private final McpJsonMapper mapper = AirlockProxy.exactNumbersMapper();

    @Test
    void readsToolArgumentsAsExactDecimals() throws IOException {
        McpSchema.CallToolRequest request = mapper.readValue(
                "{\"name\":\"brokerage__transfer\",\"arguments\":{\"amount\":1000.00000000000001,\"fee\":0.1}}",
                McpSchema.CallToolRequest.class);

        // A double would hold exactly 1000.0 and 0.1000000000000000055511151231257827...
        assertThat(request.arguments().get("amount")).isEqualTo(new BigDecimal("1000.00000000000001"));
        assertThat(request.arguments().get("fee")).isEqualTo(new BigDecimal("0.1"));
    }

    @Test
    void writesThemBackOutWithEveryDigit() throws IOException {
        // What the policy saw is exactly what the upstream server receives.
        McpSchema.CallToolRequest request = mapper.readValue(
                "{\"name\":\"t\",\"arguments\":{\"amount\":1000.00000000000001}}", McpSchema.CallToolRequest.class);

        assertThat(mapper.writeValueAsString(request.arguments())).isEqualTo("{\"amount\":1000.00000000000001}");
    }

    @Test
    void leavesWholeNumbersAsIntegers() throws IOException {
        McpSchema.CallToolRequest request = mapper.readValue(
                "{\"name\":\"t\",\"arguments\":{\"quantity\":10}}", McpSchema.CallToolRequest.class);

        assertThat(request.arguments().get("quantity")).isEqualTo(10);
    }
}
