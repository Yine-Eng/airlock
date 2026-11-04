package io.github.yineeng.airlock.proxy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConfigLoaderTest {

    @TempDir
    Path dir;

    private Path write(String yaml) throws IOException {
        return Files.writeString(dir.resolve("airlock.yaml"), yaml);
    }

    @Test
    void loadsUpstreams() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: java
                    args: ["-jar", "brokerage.jar"]
                    env:
                      MODE: test
                  - id: files-2
                    command: ./fs-server
                """);

        AirlockConfig config = ConfigLoader.load(path);

        assertThat(config.upstreams()).hasSize(2);
        AirlockConfig.Upstream brokerage = config.upstreams().get(0);
        assertThat(brokerage.id()).isEqualTo("brokerage");
        assertThat(brokerage.command()).isEqualTo("java");
        assertThat(brokerage.args()).containsExactly("-jar", "brokerage.jar");
        assertThat(brokerage.env()).containsEntry("MODE", "test");
        assertThat(config.upstreams().get(1).args()).isEmpty();
    }

    @Test
    void rejectsMissingFile() {
        assertThatThrownBy(() -> ConfigLoader.load(dir.resolve("missing.yaml")))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("not found");
    }

    @Test
    void rejectsUnknownKeys() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: java
                    comand: typo
                """);

        assertThatThrownBy(() -> ConfigLoader.load(path))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("comand");
    }

    @Test
    void rejectsDuplicateYamlKeys() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: java
                    command: python
                """);

        assertThatThrownBy(() -> ConfigLoader.load(path))
                .isInstanceOf(ConfigLoader.ConfigException.class)
                .hasMessageContaining("command");
    }

    @Test
    void rejectsDuplicateUpstreamIds() throws IOException {
        Path path = write("""
                upstreams:
                  - id: brokerage
                    command: a
                  - id: brokerage
                    command: b
                """);

        assertThatThrownBy(() -> ConfigLoader.load(path)).hasMessageContaining("duplicate upstream id");
    }

    @Test
    void rejectsIdsThatCouldCollideWithTheSeparator() throws IOException {
        for (String id : new String[] {"my_server", "Brokerage", "a.b", "1abc", ""}) {
            Path path = write("upstreams:\n  - id: '" + id + "'\n    command: java\n");

            assertThatThrownBy(() -> ConfigLoader.load(path))
                    .as("id %s", id)
                    .hasMessageContaining("invalid upstream id");
        }
    }

    @Test
    void rejectsMissingCommandAndEmptyUpstreams() throws IOException {
        Path noCommand = write("upstreams:\n  - id: brokerage\n");
        assertThatThrownBy(() -> ConfigLoader.load(noCommand)).hasMessageContaining("has no command");

        Path empty = write("upstreams: []\n");
        assertThatThrownBy(() -> ConfigLoader.load(empty)).hasMessageContaining("at least one upstream");
    }
}
