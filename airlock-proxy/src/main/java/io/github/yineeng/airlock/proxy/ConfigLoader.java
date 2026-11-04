package io.github.yineeng.airlock.proxy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Loads and validates {@link AirlockConfig}. Anything unexpected (unknown keys, duplicate keys,
 * missing fields, invalid ids) is rejected at startup rather than ignored.
 */
public final class ConfigLoader {

    /**
     * Server ids become tool-name prefixes. Lowercase letters, digits and single hyphens only: no
     * underscores, so the {@link ToolRegistry#SEPARATOR} can never appear inside an id.
     */
    static final Pattern SERVER_ID = Pattern.compile("[a-z][a-z0-9-]{0,31}");

    private static final YAMLMapper YAML = YAMLMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private ConfigLoader() {
    }

    public static AirlockConfig load(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new ConfigException("config file not found: " + path);
        }
        AirlockConfig config;
        try {
            config = YAML.readValue(path.toFile(), AirlockConfig.class);
        } catch (JacksonException e) {
            throw new ConfigException("cannot parse " + path + ": " + e.getOriginalMessage(), e);
        }
        validate(config);
        return config;
    }

    static void validate(AirlockConfig config) {
        if (config == null || config.upstreams() == null || config.upstreams().isEmpty()) {
            throw new ConfigException("at least one upstream is required");
        }
        Set<String> ids = new HashSet<>();
        for (AirlockConfig.Upstream upstream : config.upstreams()) {
            if (upstream == null) {
                throw new ConfigException("upstream entries must not be empty");
            }
            String id = upstream.id();
            if (id == null || !SERVER_ID.matcher(id).matches()) {
                throw new ConfigException("invalid upstream id '" + id
                        + "': use lowercase letters, digits and hyphens, starting with a letter (max 32)");
            }
            if (!ids.add(id)) {
                throw new ConfigException("duplicate upstream id: " + id);
            }
            if (upstream.command() == null || upstream.command().isBlank()) {
                throw new ConfigException("upstream '" + id + "' has no command");
            }
        }
    }

    /** Invalid or unreadable configuration. */
    public static final class ConfigException extends RuntimeException {

        private static final long serialVersionUID = 1L;

        public ConfigException(String message) {
            super(message);
        }

        public ConfigException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
