package io.github.yineeng.airlock.core.approval;

import io.github.yineeng.airlock.core.canonical.CanonicalJson;
import io.github.yineeng.airlock.core.canonical.CanonicalJsonException;
import io.github.yineeng.airlock.core.canonical.Sha256;
import io.github.yineeng.airlock.core.policy.CallFingerprint;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;

/**
 * A tool call that airlock is holding until a person approves or rejects it. airlock writes one
 * file per held call, {@code requests/<ref>.json}, for the person to review.
 *
 * <p>The file carries the call in its exact canonical form, the same text the call's fingerprint
 * is computed from. What the person reads is therefore exactly what an approval is tied to: if the
 * file were altered to show a different call, the approval would be for that different call and
 * would not match the one airlock is holding.
 *
 * @param ref the reference the agent was given, 12 lowercase hex digits
 * @param instance the airlock process holding the call, 12 lowercase hex digits
 * @param call the canonical JSON of the call: {@code {"arguments":…,"format":"airlock.call.v1","tool":…}}
 * @param sha256 the call's fingerprint, the SHA-256 of {@code call}
 * @param requestedAt when the call was first held
 * @param expiresAt when the call stops waiting for a decision
 * @param replaces the ref this call was held under before, if a decision on that ref could never
 *     count (for example, its approval expired unused); null for a call held for the first time
 */
public record HeldCall(String ref, String instance, String call, String sha256, Instant requestedAt, Instant expiresAt,
        String replaces) {

    static final int VERSION = 1;

    private static final Set<String> KEYS = Set.of("version", "ref", "instance", "call", "sha256", "requested_at", "expires_at");
    private static final Set<String> OPTIONAL_KEYS = Set.of("replaces");
    private static final Pattern PLAIN_NAME = Pattern.compile("[A-Za-z0-9_.-]{1,128}");
    private static final Set<String> CALL_KEYS = Set.of("arguments", "format", "tool");

    public HeldCall {
        Objects.requireNonNull(ref, "ref");
        Objects.requireNonNull(instance, "instance");
        Objects.requireNonNull(call, "call");
        Objects.requireNonNull(sha256, "sha256");
        Objects.requireNonNull(requestedAt, "requestedAt");
        Objects.requireNonNull(expiresAt, "expiresAt");
    }

    /** A call held for the first time. */
    public HeldCall(String ref, String instance, String call, String sha256, Instant requestedAt, Instant expiresAt) {
        this(ref, instance, call, sha256, requestedAt, expiresAt, null);
    }

    /** A call held from {@code now} until {@code ttl} later. */
    public static HeldCall of(String ref, String instance, CallFingerprint fingerprint, Instant now, Duration ttl) {
        return of(ref, instance, fingerprint, now, ttl, null);
    }

    /** A call held from {@code now} until {@code ttl} later, in place of the call held under {@code replaces}. */
    public static HeldCall of(String ref, String instance, CallFingerprint fingerprint, Instant now, Duration ttl,
            String replaces) {
        return new HeldCall(ref, instance, fingerprint.canonicalJson(), fingerprint.sha256(), now, now.plus(ttl),
                replaces);
    }

    /** The tool the call is for, e.g. {@code brokerage__transfer}. */
    public String tool() {
        return (String) parts().get("tool");
    }

    /** The call's arguments, as parsed JSON. */
    @SuppressWarnings("unchecked")
    public Map<String, Object> arguments() {
        return (Map<String, Object>) parts().get("arguments");
    }

    private Map<String, Object> parts() {
        return parseCall(call);
    }

    /**
     * The tool's name for showing to a person: as it is if it holds only letters, digits and
     * {@code _ . -}, otherwise as an escaped JSON string (see {@link #argumentsForDisplay}).
     */
    public String toolForDisplay() {
        String tool = tool();
        return PLAIN_NAME.matcher(tool).matches() ? tool : ApprovalJson.display(tool, false);
    }

    /**
     * The arguments for showing to a person: JSON in printable ASCII only, so nothing in them can
     * disguise what is shown, with decimals written out in full.
     *
     * @param indented one key per line if true, one line if false
     */
    public String argumentsForDisplay(boolean indented) {
        return ApprovalJson.display(arguments(), indented);
    }

    /** The file's contents. */
    public String toJson() {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("version", VERSION);
        fields.put("ref", ref);
        fields.put("instance", instance);
        fields.put("call", call);
        fields.put("sha256", sha256);
        fields.put("requested_at", requestedAt.toString());
        fields.put("expires_at", expiresAt.toString());
        if (replaces != null) {
            fields.put("replaces", replaces);
        }
        return ApprovalJson.write(fields);
    }

    /**
     * Reads a held call's file, checking everything: every key and format, that the call is in
     * canonical form, and that the fingerprint is the call's.
     *
     * @param source where the text came from, for error messages
     * @throws ApprovalFileException listing every problem found
     */
    public static HeldCall parse(String json, String source) {
        ApprovalJson.Fields fields = ApprovalJson.read(json, source, "held call", KEYS, OPTIONAL_KEYS);
        fields.version(VERSION);
        String ref = fields.text("ref", ApprovalJson.REF, "12 lowercase hex digits");
        String instance = fields.text("instance", ApprovalJson.REF, "12 lowercase hex digits");
        String call = fields.text("call", null, "text");
        String sha256 = fields.text("sha256", ApprovalJson.SHA256, "64 lowercase hex digits");
        Instant requestedAt = fields.instant("requested_at");
        Instant expiresAt = fields.instant("expires_at");
        String replaces = fields.text("replaces", ApprovalJson.REF, "12 lowercase hex digits");
        if (replaces != null && replaces.equals(ref)) {
            fields.problem("replaces: must not be the call's own ref");
        }
        if (call != null) {
            String problem = callProblem(call);
            if (problem != null) {
                fields.problem("call: " + problem);
            } else if (sha256 != null && !Sha256.hex(call).equals(sha256)) {
                fields.problem("sha256: is not the fingerprint of the call (was the file edited?)");
            }
        }
        if (requestedAt != null && expiresAt != null && !expiresAt.isAfter(requestedAt)) {
            fields.problem("expires_at: must be after requested_at");
        }
        fields.check();
        return new HeldCall(ref, instance, call, sha256, requestedAt, expiresAt, replaces);
    }

    /** Why the text is not a canonical call, or null if it is one. */
    private static String callProblem(String call) {
        Map<String, Object> parts;
        try {
            parts = parseCall(call);
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
        if (!parts.keySet().equals(CALL_KEYS)) {
            return "must have exactly the keys arguments, format and tool";
        }
        if (!CallFingerprint.FORMAT.equals(parts.get("format"))) {
            return "format must be " + CallFingerprint.FORMAT;
        }
        if (!(parts.get("tool") instanceof String)) {
            return "tool must be text";
        }
        if (!(parts.get("arguments") instanceof Map)) {
            return "arguments must be an object";
        }
        try {
            if (!CanonicalJson.write(parts).equals(call)) {
                return "is not in canonical form";
            }
        } catch (CanonicalJsonException e) {
            return "is not in canonical form: " + e.getMessage();
        }
        return null;
    }

    private static Map<String, Object> parseCall(String call) {
        Object value;
        try {
            value = ApprovalJson.JSON.readValue(call, Object.class);
        } catch (JacksonException e) {
            throw new IllegalArgumentException("is not valid JSON: " + e.getOriginalMessage());
        }
        if (!(value instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("must be a JSON object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> parts = (Map<String, Object>) map;
        return parts;
    }
}
