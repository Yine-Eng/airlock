package io.github.yineeng.airlock.proxy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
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

    /**
     * A config file as read at startup: the config, and the file it was parsed from with the
     * SHA-256 of exactly the bytes that were parsed.
     */
    public record Loaded(AirlockConfig config, FileSnapshot file) {
    }

    /** Reads and validates a config file. */
    public static AirlockConfig load(Path path) {
        return read(path).config();
    }

    /**
     * Reads a config file once, then parses those same bytes, so the fingerprint in the audit log
     * is the fingerprint of the config in force even if the file changes a moment later.
     */
    public static Loaded read(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new ConfigException("config file not found: " + path);
        }
        FileSnapshot file;
        try {
            file = FileSnapshot.read(path);
        } catch (IOException e) {
            throw new ConfigException("cannot read " + path + ": " + e.getMessage(), e);
        }
        return parse(file);
    }

    /** Parses and validates a config file as it was read, without reading it again. */
    static Loaded parse(FileSnapshot file) {
        AirlockConfig config;
        try {
            config = YAML.readValue(file.text(), AirlockConfig.class);
        } catch (JacksonException e) {
            throw new ConfigException("cannot parse " + file.path() + ": " + e.getOriginalMessage(), e);
        }
        validate(config);
        return new Loaded(withPolicyResolved(config, file.path()), file);
    }

    /**
     * Resolves a relative policy path against the config file's directory, not the directory
     * airlock happens to be started from. Started from somewhere else, a working-directory path
     * could silently pick up a different file with the same name.
     */
    private static AirlockConfig withPolicyResolved(AirlockConfig config, Path configFile) {
        Path dir = configFile.toAbsolutePath().getParent();
        Path policy = dir.resolve(config.policy()).normalize();
        return new AirlockConfig(policy.toString(), config.upstreams(), config.approvals());
    }

    static void validate(AirlockConfig config) {
        if (config == null || config.upstreams() == null || config.upstreams().isEmpty()) {
            throw new ConfigException("at least one upstream is required");
        }
        if (config.policy() == null || config.policy().isBlank()) {
            // No default policy: running without one would mean either allowing or denying
            // everything, and neither should happen because a line was forgotten.
            throw new ConfigException("policy is required: point it at a policy file, e.g. 'policy: policy.yaml'");
        }
        try {
            Path.of(config.policy());
        } catch (InvalidPathException e) {
            throw new ConfigException("policy is not a valid path: " + config.policy());
        }
        try {
            config.approvalSettings();
        } catch (IllegalArgumentException e) {
            throw new ConfigException(e.getMessage());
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

    /**
     * The lockfile that belongs to a config file: same directory, same base name, {@code .lock}
     * extension. {@code deploy/airlock.yaml} pairs with {@code deploy/airlock.lock}, so several
     * configs can share a directory without sharing a lockfile.
     */
    public static Path lockfileFor(Path configFile) {
        return sibling(configFile, ".lock");
    }

    /**
     * The approvals folder that belongs to a config file: same directory, same base name,
     * {@code .approvals} extension, e.g. {@code deploy/airlock.approvals} for
     * {@code deploy/airlock.yaml}.
     */
    public static Path approvalsFor(Path configFile) {
        return sibling(configFile, ".approvals");
    }

    /**
     * The audit folder that belongs to a config file: same directory, same base name,
     * {@code .audit} extension, e.g. {@code deploy/airlock.audit} for {@code deploy/airlock.yaml}.
     */
    public static Path auditFor(Path configFile) {
        return sibling(configFile, ".audit");
    }

    /** The config file's path with its extension replaced; never the config file itself. */
    private static Path sibling(Path configFile, String extension) {
        Path absolute = configFile.toAbsolutePath().normalize();
        String name = absolute.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String base = dot > 0 ? name.substring(0, dot) : name;
        Path sibling = absolute.resolveSibling(base + extension);
        if (sibling.equals(absolute)) {
            throw new ConfigException("the config file must not be named *" + extension + ": " + configFile);
        }
        return sibling;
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
