package io.github.yineeng.airlock.core.lock;

import io.github.yineeng.airlock.core.canonical.CanonicalJson;
import io.github.yineeng.airlock.core.canonical.CanonicalJsonException;
import io.github.yineeng.airlock.core.canonical.Sha256;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.util.DefaultIndenter;
import tools.jackson.core.util.DefaultPrettyPrinter;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The approved definition of every upstream tool, written by {@code airlock lock} and reviewed by
 * a person like any other lockfile. airlock only serves tools whose current definition matches.
 *
 * <p>Each entry keeps the whole definition, not just its fingerprint, so a review (or a
 * {@code git diff}) shows exactly what a tool says about itself, and the policy can be checked
 * against what was approved rather than against whatever an upstream says today.
 *
 * <p>The file is JSON with sorted keys, so the same tools always produce the same bytes:
 * <pre>{@code
 * {
 *   "version" : 1,
 *   "tools" : {
 *     "brokerage__transfer" : {
 *       "sha256" : "…",
 *       "definition" : { "description" : "…", "inputSchema" : { … }, "name" : "transfer" }
 *     }
 *   }
 * }
 * }</pre>
 */
public final class ToolLockfile {

    public static final int VERSION = 1;

    /** Names the layout that is hashed. Change it if the layout ever changes. */
    static final String FORMAT = "airlock.tool.v1";

    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");
    private static final Set<String> TOP_LEVEL_KEYS = Set.of("version", "tools");
    private static final Set<String> ENTRY_KEYS = Set.of("sha256", "definition");

    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.USE_BIG_DECIMAL_FOR_FLOATS)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    /** Two-space indents and "\n" on every system, so the file is identical wherever it is written. */
    private static final DefaultPrettyPrinter PRETTY = new DefaultPrettyPrinter()
            .withObjectIndenter(new DefaultIndenter("  ", "\n"))
            .withArrayIndenter(new DefaultIndenter("  ", "\n"));

    /** One approved tool. */
    public record LockedTool(String sha256, Map<String, Object> definition) {

        public LockedTool {
            Objects.requireNonNull(sha256, "sha256");
            definition = Collections.unmodifiableMap(new LinkedHashMap<>(definition));
        }
    }

    /**
     * How the current tools compare with the approved ones. Every list is sorted by name.
     *
     * @param matching tools whose definition is exactly the approved one
     * @param changed tools whose definition differs from the approved one
     * @param added tools that were never approved
     * @param missing approved tools that are no longer offered
     */
    public record Comparison(List<String> matching, List<String> changed, List<String> added, List<String> missing) {

        public Comparison {
            matching = List.copyOf(matching);
            changed = List.copyOf(changed);
            added = List.copyOf(added);
            missing = List.copyOf(missing);
        }

        /** True if the current tools are exactly the approved ones. */
        public boolean unchanged() {
            return changed.isEmpty() && added.isEmpty() && missing.isEmpty();
        }
    }

    private final Map<String, LockedTool> tools;

    private ToolLockfile(Map<String, LockedTool> tools) {
        this.tools = Collections.unmodifiableMap(new TreeMap<>(tools));
    }

    /**
     * Approves the given definitions.
     *
     * @param definitions every exposed tool name mapped to its definition as parsed JSON (see
     *     {@link #definitionFromJson})
     * @throws LockfileException if a definition has no exact fingerprint, naming each such tool
     */
    public static ToolLockfile of(Map<String, Map<String, Object>> definitions) {
        Map<String, LockedTool> tools = new TreeMap<>();
        List<String> problems = new ArrayList<>();
        definitions.forEach((name, definition) -> {
            try {
                tools.put(name, new LockedTool(fingerprint(name, definition), definition));
            } catch (CanonicalJsonException e) {
                problems.add(name + ": the definition cannot be fingerprinted: " + e.getMessage());
            }
        });
        if (!problems.isEmpty()) {
            throw new LockfileException("cannot lock the upstream tools", problems);
        }
        return new ToolLockfile(tools);
    }

    /**
     * The fingerprint of one tool definition. The exposed name is part of what is hashed, so the
     * same definition under another name is a different tool.
     *
     * @throws CanonicalJsonException if the definition has no exact canonical form
     */
    public static String fingerprint(String tool, Map<String, Object> definition) {
        return Sha256.hex(CanonicalJson.write(Map.of("format", FORMAT, "tool", tool, "definition", definition)));
    }

    /**
     * Parses a tool definition the same way the lockfile itself is read: decimals as exact
     * BigDecimal values. Current and approved definitions must be read alike to compare equal.
     *
     * @throws IllegalArgumentException if the text is not a JSON object
     */
    public static Map<String, Object> definitionFromJson(String json) {
        Object value;
        try {
            value = JSON.readValue(json, Object.class);
        } catch (JacksonException e) {
            throw new IllegalArgumentException("not valid JSON: " + e.getOriginalMessage(), e);
        }
        if (!(value instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("a tool definition must be a JSON object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> definition = (Map<String, Object>) map;
        return definition;
    }

    /** Approved tools by exposed name, sorted. */
    public Map<String, LockedTool> tools() {
        return tools;
    }

    /**
     * Each approved tool's input schema, for checking the policy against what was approved. A
     * definition without an object {@code inputSchema} maps to an empty schema (no fields).
     */
    public Map<String, Map<String, Object>> inputSchemas() {
        Map<String, Map<String, Object>> schemas = new TreeMap<>();
        tools.forEach((name, tool) -> {
            @SuppressWarnings("unchecked")
            Map<String, Object> schema = tool.definition().get("inputSchema") instanceof Map<?, ?> m
                    ? (Map<String, Object>) m
                    : Map.of();
            schemas.put(name, schema);
        });
        return schemas;
    }

    /**
     * Compares current definitions with the approved ones. A current definition that cannot be
     * fingerprinted can never match, so it counts as changed (or added, if it was never approved).
     */
    public Comparison compare(Map<String, Map<String, Object>> current) {
        List<String> matching = new ArrayList<>();
        List<String> changed = new ArrayList<>();
        List<String> added = new ArrayList<>();
        new TreeMap<>(current).forEach((name, definition) -> {
            LockedTool approved = tools.get(name);
            if (approved == null) {
                added.add(name);
            } else if (matches(approved, name, definition)) {
                matching.add(name);
            } else {
                changed.add(name);
            }
        });
        List<String> missing = tools.keySet().stream().filter(name -> !current.containsKey(name)).toList();
        return new Comparison(matching, changed, added, missing);
    }

    /** True if the definition is exactly the approved one for that name. */
    public boolean approves(String name, Map<String, Object> definition) {
        LockedTool approved = tools.get(name);
        return approved != null && matches(approved, name, definition);
    }

    private static boolean matches(LockedTool approved, String name, Map<String, Object> definition) {
        try {
            return approved.sha256().equals(fingerprint(name, definition));
        } catch (CanonicalJsonException e) {
            return false;
        }
    }

    // ---- reading ---------------------------------------------------------------------------

    /**
     * Reads a lockfile and checks that every fingerprint matches its definition.
     *
     * @throws LockfileException if the file is missing, unreadable, malformed or edited by hand
     */
    public static ToolLockfile read(Path path) {
        if (!Files.isRegularFile(path)) {
            throw new LockfileException("lockfile not found: " + path);
        }
        try {
            return parse(Files.readString(path), path.toString());
        } catch (IOException e) {
            throw new LockfileException("cannot read lockfile " + path + ": " + e.getMessage());
        }
    }

    /**
     * Parses lockfile text. Every mistake is collected and reported together.
     *
     * @param source where the text came from, used in error messages
     */
    public static ToolLockfile parse(String json, String source) {
        Object root;
        try {
            root = JSON.readValue(json, Object.class);
        } catch (JacksonException e) {
            throw new LockfileException("cannot parse lockfile " + source + ": " + e.getOriginalMessage());
        }
        List<String> problems = new ArrayList<>();
        Map<String, LockedTool> tools = new TreeMap<>();
        if (!(root instanceof Map<?, ?> top)) {
            problems.add("the file must be a JSON object with 'version' and 'tools'");
        } else {
            unknownKeys(top, TOP_LEVEL_KEYS, "", problems);
            Object version = top.get("version");
            if (!(version instanceof Integer v && v == VERSION)) {
                problems.add("version: must be " + VERSION);
            }
            if (!(top.get("tools") instanceof Map<?, ?> entries)) {
                problems.add("tools: must be an object mapping tool names to entries");
            } else {
                entries.forEach((name, entry) -> readEntry((String) name, entry, tools, problems));
            }
        }
        if (!problems.isEmpty()) {
            throw new LockfileException("invalid lockfile " + source, problems);
        }
        return new ToolLockfile(tools);
    }

    private static void readEntry(String name, Object entry, Map<String, LockedTool> tools, List<String> problems) {
        String at = "tools." + name;
        if (!(entry instanceof Map<?, ?> fields)) {
            problems.add(at + ": must be an object with 'sha256' and 'definition'");
            return;
        }
        int before = problems.size();
        unknownKeys(fields, ENTRY_KEYS, at + ".", problems);
        if (!(fields.get("sha256") instanceof String sha256 && SHA256.matcher(sha256).matches())) {
            problems.add(at + ".sha256: must be 64 lowercase hex digits");
        }
        if (!(fields.get("definition") instanceof Map<?, ?>)) {
            problems.add(at + ".definition: must be an object");
        }
        if (problems.size() > before) {
            return;
        }
        String sha256 = (String) fields.get("sha256");
        @SuppressWarnings("unchecked")
        Map<String, Object> definition = (Map<String, Object>) fields.get("definition");
        String actual;
        try {
            actual = fingerprint(name, definition);
        } catch (CanonicalJsonException e) {
            problems.add(at + ".definition: cannot be fingerprinted: " + e.getMessage());
            return;
        }
        if (!actual.equals(sha256)) {
            // Someone changed the definition or the fingerprint by hand. Approving tools is what
            // 'airlock lock' is for; a hand edit cannot be trusted to mean what it seems to.
            problems.add(at + ": the fingerprint does not match the definition (edited by hand?);"
                    + " run 'airlock lock' to approve the tools again");
            return;
        }
        tools.put(name, new LockedTool(sha256, definition));
    }

    private static void unknownKeys(Map<?, ?> map, Set<String> allowed, String prefix, List<String> problems) {
        for (Object key : map.keySet()) {
            if (!allowed.contains(key)) {
                problems.add(prefix + key + ": unknown key (expected: "
                        + String.join(", ", allowed.stream().sorted().toList()) + ")");
            }
        }
    }

    // ---- writing ---------------------------------------------------------------------------

    /** The file's text: sorted keys, two-space indents, "\n" line endings and a final newline. */
    public String toJson() {
        Map<String, Object> entries = new TreeMap<>();
        tools.forEach((name, tool) -> {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("sha256", tool.sha256());
            entry.put("definition", sorted(tool.definition()));
            entries.put(name, entry);
        });
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", VERSION);
        root.put("tools", entries);
        return JSON.writer().with(PRETTY).writeValueAsString(root) + "\n";
    }

    /**
     * Writes the lockfile in one step: the text goes to a temporary file in the same directory,
     * which then replaces the target. A crash leaves the old lockfile or the new one, never half
     * of one.
     */
    public void write(Path path) throws IOException {
        Path target = path.toAbsolutePath();
        Path temp = Files.createTempFile(target.getParent(), "." + target.getFileName(), ".tmp");
        try {
            Files.writeString(temp, toJson());
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static Object sorted(Object value) {
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> copy = new TreeMap<>();
            map.forEach((k, v) -> copy.put((String) k, sorted(v)));
            return copy;
        }
        if (value instanceof List<?> list) {
            return list.stream().map(ToolLockfile::sorted).toList();
        }
        return value;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof ToolLockfile other && tools.equals(other.tools);
    }

    @Override
    public int hashCode() {
        return tools.hashCode();
    }
}
