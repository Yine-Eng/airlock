package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.audit.AuditEvent.Approval;
import io.github.yineeng.airlock.core.audit.AuditEvent.ApprovalOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Guardrail;
import io.github.yineeng.airlock.core.audit.AuditEvent.ResultOutcome;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.canonical.CanonicalJson;
import io.github.yineeng.airlock.core.canonical.Sha256;
import io.github.yineeng.airlock.core.policy.Decision;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * One record of the audit log: an {@link AuditEvent} and its place in the hash chain.
 *
 * <p>A record is stored as one line: its fields as a JSON object in the standard form of RFC 8785
 * ({@link CanonicalJson}), followed by a line break. A record's hash is the SHA-256 of that line's
 * UTF-8 bytes without the line break, and the next record's {@code prev} holds it. Because each
 * line includes its own {@code prev}, each hash covers the whole log before it.
 *
 * <p>Every record has these fields, besides its event's: {@code version} (the format, now
 * {@value #VERSION}), {@code seq}, {@code prev}, {@code time}, {@code instance} and {@code type}.
 *
 * @param seq the record's number in the log, counting from 1
 * @param prev the previous record's hash, or {@link #GENESIS} for the first record
 * @param time when the record was made, kept to the millisecond
 * @param instance the airlock process that wrote it, as {@code airlock pending} names it
 * @param event what it says
 */
public record AuditRecord(long seq, String prev, Instant time, String instance, AuditEvent event) {

    /** The format version this airlock writes and reads. */
    public static final int VERSION = 1;

    /** The first record's {@code prev}: 64 zeros, since no record comes before it. */
    public static final String GENESIS = "0".repeat(64);

    /**
     * The longest line airlock writes or reads, in bytes without the line break. Records are a few
     * hundred bytes; the limit keeps a damaged file with no line breaks from being read into memory.
     */
    public static final int MAX_LINE_BYTES = 64 * 1024;

    /** UTC, always with three digits of milliseconds, so a time has exactly one way to be written. */
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withResolverStyle(ResolverStyle.STRICT);

    /** Rejects duplicate keys and anything after the object. */
    private static final JsonMapper JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private static final List<String> COMMON = List.of("version", "seq", "prev", "time", "instance", "type");

    /** Each type's own keys. */
    private static final Map<String, List<String>> KEYS = Map.of(
            "start", List.of("airlock_version", "config", "config_sha256", "policy", "policy_sha256", "lockfile",
                    "lockfile_sha256", "decisions", "decisions_writable", "guardrails_writable",
                    "request_ttl_seconds", "approval_ttl_seconds"),
            "decision", List.of("ref", "tool", "decision", "rules", "reason", "call_sha256", "approval"),
            "result", List.of("ref", "tool", "decision_seq", "outcome", "latency_ms"),
            "torn", List.of("offset", "length", "sha256"),
            "stop", List.of());

    private static final List<String> APPROVAL_KEYS = List.of("outcome", "replaces", "by", "decided_at");

    public AuditRecord {
        AuditChecks.count(seq, 1, "seq");
        prev = AuditChecks.sha256(prev, "prev");
        time = Objects.requireNonNull(time, "time").truncatedTo(ChronoUnit.MILLIS);
        instance = AuditChecks.ref(instance, "instance");
        Objects.requireNonNull(event, "event");
        if (event instanceof CallResult result && result.decisionSeq() >= seq) {
            throw new IllegalArgumentException("decision_seq: must be the seq of an earlier record");
        }
    }

    /** The record as stored, without the line break. */
    public String line() {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("version", VERSION);
        fields.put("seq", seq);
        fields.put("prev", prev);
        fields.put("time", time(time));
        fields.put("instance", instance);
        fields.put("type", event.type());
        fields.putAll(event.fields());
        return CanonicalJson.write(fields);
    }

    /** This record's hash: what the next record's {@code prev} holds. */
    public String hash() {
        return hash(line());
    }

    /** The hash of a stored line, given without its line break. */
    public static String hash(String line) {
        return Sha256.hex(line);
    }

    /** The line's bytes as stored, without the line break: what is hashed and written. */
    public byte[] bytes() {
        return line().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Reads a stored line from its bytes, given without the line break. The bytes must be valid
     * UTF-8, at most {@link #MAX_LINE_BYTES} long, and then pass {@link #parse(String)}. Because that
     * requires the line to be exactly what airlock writes, the record's {@link #bytes()} are then
     * exactly these bytes.
     *
     * @throws AuditFormatException if they are not
     */
    public static AuditRecord parse(byte[] line) {
        if (line.length > MAX_LINE_BYTES) {
            throw AuditFormatException.invalid("longer than " + MAX_LINE_BYTES + " bytes");
        }
        String text;
        try {
            text = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(line)).toString();
        } catch (CharacterCodingException e) {
            throw AuditFormatException.invalid("not valid UTF-8");
        }
        return parse(text);
    }

    /** A time as records write it, such as {@code 2026-12-23T14:05:09.120Z}. */
    static String time(Instant time) {
        return TIME.format(LocalDateTime.ofInstant(time, ZoneOffset.UTC));
    }

    /**
     * Reads a stored line, given without its line break. The line must be exactly what airlock
     * writes for the record it holds: the same keys, values and escapes, in the standard form, so
     * that its hash can be trusted to mean what the record says.
     *
     * @throws AuditFormatException if it is not; {@link AuditFormatException#unsupportedVersion()}
     *     tells a record of an unknown format version from a damaged one
     */
    public static AuditRecord parse(String line) {
        Object value;
        try {
            value = JSON.readValue(line, Object.class);
        } catch (JacksonException e) {
            throw AuditFormatException.invalid("not valid JSON"
                    + (e.getLocation() == null ? "" : " (column " + e.getLocation().getColumnNr() + ")"));
        }
        if (!(value instanceof Map<?, ?> map)) {
            throw AuditFormatException.invalid("not a JSON object");
        }
        Fields fields = new Fields(map, "");

        Object version = map.get("version");
        if (!(version instanceof Integer || version instanceof Long || version instanceof BigInteger)) {
            throw AuditFormatException.invalid("version: must be a whole number");
        }
        if (!version.toString().equals(Integer.toString(VERSION))) {
            throw AuditFormatException.unsupportedVersion("version " + version + " is not supported (this airlock"
                    + " reads version " + VERSION + ")");
        }
        String type = fields.text("type");
        List<String> own = KEYS.get(type);
        if (own == null) {
            throw AuditFormatException.invalid("type: unknown type '" + type + "'");
        }
        List<String> keys = new ArrayList<>(COMMON);
        keys.addAll(own);
        fields.expectKeys(keys);

        AuditRecord record;
        try {
            record = new AuditRecord(fields.count("seq"), fields.text("prev"), fields.time("time"),
                    fields.text("instance"), event(type, fields));
        } catch (IllegalArgumentException e) {
            throw AuditFormatException.invalid(e.getMessage());
        }
        if (!record.line().equals(line)) {
            throw AuditFormatException.invalid("not written as airlock writes this record (standard JSON form,"
                    + " escaped text, reason at most " + AuditEvent.MAX_REASON + " characters)");
        }
        return record;
    }

    private static AuditEvent event(String type, Fields fields) {
        return switch (type) {
            case "start" -> new Start(fields.text("airlock_version"), fields.text("config"),
                    fields.text("config_sha256"), fields.text("policy"), fields.text("policy_sha256"),
                    fields.text("lockfile"), fields.text("lockfile_sha256"), fields.text("decisions"),
                    fields.bool("decisions_writable"), guardrails(fields.texts("guardrails_writable")),
                    fields.count("request_ttl_seconds"), fields.count("approval_ttl_seconds"));
            case "decision" -> new CallDecision(fields.text("ref"), fields.text("tool"),
                    Decision.fromPolicyName(fields.text("decision")).orElseThrow(() ->
                            new IllegalArgumentException("decision: must be one of allow, require_approval, deny")),
                    fields.texts("rules"), fields.text("reason"), fields.nullableText("call_sha256"),
                    approval(fields.nullableObject("approval")));
            case "result" -> new CallResult(fields.text("ref"), fields.text("tool"), fields.count("decision_seq"),
                    ResultOutcome.of(fields.text("outcome")).orElseThrow(() ->
                            new IllegalArgumentException("outcome: must be one of ok, error, unknown")),
                    fields.count("latency_ms"));
            case "torn" -> new Torn(fields.count("offset"), fields.count("length"), fields.text("sha256"));
            case "stop" -> new Stop();
            default -> throw new IllegalStateException("no reader for type " + type);
        };
    }

    private static Set<Guardrail> guardrails(List<String> names) {
        Set<Guardrail> guardrails = EnumSet.noneOf(Guardrail.class);
        for (String name : names) {
            guardrails.add(Guardrail.of(name).orElseThrow(() ->
                    new IllegalArgumentException("guardrails_writable: each must be config, policy or lockfile")));
        }
        return guardrails;
    }

    private static Approval approval(Fields fields) {
        if (fields == null) {
            return null;
        }
        fields.expectKeys(APPROVAL_KEYS);
        return new Approval(ApprovalOutcome.of(fields.text("outcome")).orElseThrow(() ->
                        new IllegalArgumentException("approval.outcome: must be one of held, waiting, approved,"
                                + " rejected, full")),
                fields.nullableText("replaces"), fields.nullableText("by"), fields.nullableTime("decided_at"));
    }

    /** A parsed JSON object's fields, each read as the type it must have. */
    private record Fields(Map<?, ?> map, String prefix) {

        void expectKeys(List<String> keys) {
            Set<String> missing = new TreeSet<>(keys);
            Set<String> unexpected = new TreeSet<>();
            for (Object key : map.keySet()) {
                if (!missing.remove(key)) {
                    unexpected.add(String.valueOf(key));
                }
            }
            // "approval: missing key(s): by" for a nested object, "missing key(s): seq" for the record.
            String where = prefix.isEmpty() ? "" : prefix.substring(0, prefix.length() - 1) + ": ";
            if (!missing.isEmpty()) {
                throw AuditFormatException.invalid(where + "missing key(s): " + String.join(", ", missing));
            }
            if (!unexpected.isEmpty()) {
                throw AuditFormatException.invalid(where + "unexpected key(s): " + String.join(", ", unexpected));
            }
        }

        private Object get(String key) {
            return map.get(key);
        }

        String text(String key) {
            if (get(key) instanceof String s) {
                return s;
            }
            throw wrong(key, "text");
        }

        String nullableText(String key) {
            return get(key) == null ? null : text(key);
        }

        long count(String key) {
            if (get(key) instanceof Integer || get(key) instanceof Long) {
                return ((Number) get(key)).longValue();
            }
            throw wrong(key, "a whole number");
        }

        boolean bool(String key) {
            if (get(key) instanceof Boolean b) {
                return b;
            }
            throw wrong(key, "true or false");
        }

        List<String> texts(String key) {
            if (get(key) instanceof List<?> list && list.stream().allMatch(String.class::isInstance)) {
                return list.stream().map(String.class::cast).toList();
            }
            throw wrong(key, "a list of text");
        }

        Instant time(String key) {
            String text = text(key);
            try {
                return LocalDateTime.parse(text, TIME).toInstant(ZoneOffset.UTC);
            } catch (DateTimeParseException e) {
                throw wrong(key, "a UTC time such as 2026-12-23T14:05:09.120Z");
            }
        }

        Instant nullableTime(String key) {
            return get(key) == null ? null : time(key);
        }

        Fields nullableObject(String key) {
            if (get(key) == null) {
                return null;
            }
            if (get(key) instanceof Map<?, ?> object) {
                return new Fields(object, prefix + key + ".");
            }
            throw wrong(key, "an object");
        }

        private AuditFormatException wrong(String key, String what) {
            return AuditFormatException.invalid(prefix + key + ": must be " + what);
        }
    }
}
