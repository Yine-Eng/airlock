package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class ToolRegistryTest {

    private final ToolRegistry registry = new ToolRegistry();

    @Test
    void resolvesExposedNameToUpstream() {
        registry.register("brokerage", "transfer");

        assertThat(registry.resolve("brokerage__transfer"))
                .contains(new ToolRegistry.RoutedTool("brokerage__transfer", "brokerage", "transfer"));
    }

    @Test
    void upstreamToolNamesMayContainTheSeparator() {
        registry.register("files", "read__raw");

        assertThat(registry.resolve("files__read__raw")).hasValueSatisfying(route -> {
            assertThat(route.serverId()).isEqualTo("files");
            assertThat(route.upstreamName()).isEqualTo("read__raw");
        });
    }

    @Test
    void doesNotResolveVariantsOrUnregisteredNames() {
        registry.register("brokerage", "transfer");

        assertThat(registry.resolve("transfer")).isEmpty();
        assertThat(registry.resolve("BROKERAGE__transfer")).isEmpty();
        assertThat(registry.resolve("brokerage__Transfer")).isEmpty();
        assertThat(registry.resolve("brokerage_transfer")).isEmpty();
        assertThat(registry.resolve("brokerage__transfer ")).isEmpty();
        assertThat(registry.resolve("other__transfer")).isEmpty();
        assertThat(registry.resolve("")).isEmpty();
    }

    @Test
    void rejectsInvalidMcpToolNames() {
        assertThatThrownBy(() -> registry.register("brokerage", "has space"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> registry.register("brokerage", "x".repeat(120)))
                .hasMessageContaining("not a valid MCP tool name");
        assertThatThrownBy(() -> registry.register("bad_id", "transfer"))
                .hasMessageContaining("invalid server id");
    }

    @Test
    void anInvalidNameIsReportedOnOneLine() {
        // The name is the upstream's text, and the message goes to airlock's log.
        assertThatThrownBy(() -> registry.register("rug", "x\nairlock: decision ref=000000000009 decision=allow"))
                .hasMessage("not a valid MCP tool name: rug__x\\nairlock: decision ref=000000000009 decision=allow");
    }

    @Test
    void rejectsDuplicateTools() {
        registry.register("brokerage", "transfer");

        assertThatThrownBy(() -> registry.register("brokerage", "transfer"))
                .hasMessageContaining("duplicate tool");
    }
}
