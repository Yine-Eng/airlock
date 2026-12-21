package io.github.yineeng.airlock.core.policy;

import io.github.yineeng.airlock.core.canonical.CanonicalJson;
import io.github.yineeng.airlock.core.canonical.CanonicalJsonException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;

/**
 * A fingerprint of one exact tool call: which tool, with exactly which arguments.
 *
 * <p>The call is written in its canonical form (RFC 8785) and hashed with SHA-256. Two calls get
 * the same fingerprint exactly when they mean the same thing, however their JSON was laid out:
 * key order, spacing and number spelling ({@code 1000}, {@code 1000.0}, {@code 1e3}) make no
 * difference, while any change to the tool or to any argument value gives a different
 * fingerprint. Approvals (M2) and audit records (M3) are tied to this fingerprint.
 *
 * <p>The canonical form wraps the call with a format name, so a fingerprint of a call can never be
 * mistaken for a fingerprint of some other kind of data, and the format can change later without
 * old and new fingerprints colliding.
 *
 * @param canonicalJson the exact text that was hashed
 * @param sha256 the SHA-256 of that text's UTF-8 bytes, as 64 lowercase hex digits
 */
public record CallFingerprint(String canonicalJson, String sha256) {

    /** Names this layout. Change it if the layout ever changes. */
    static final String FORMAT = "airlock.call.v1";

    public CallFingerprint {
        Objects.requireNonNull(canonicalJson, "canonicalJson");
        Objects.requireNonNull(sha256, "sha256");
    }

    /**
     * Fingerprints a call.
     *
     * @throws CanonicalJsonException if an argument has no exact canonical form (see
     *     {@link CanonicalJson#write}); such a call must be denied
     */
    public static CallFingerprint of(ToolCall call) {
        String canonical = CanonicalJson.write(Map.of(
                "format", FORMAT,
                "tool", call.tool(),
                "arguments", call.arguments()));
        return new CallFingerprint(canonical, sha256(canonical));
    }

    private static String sha256(String text) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java runtime provides SHA-256", e);
        }
    }
}
