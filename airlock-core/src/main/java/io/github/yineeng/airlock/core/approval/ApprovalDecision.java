package io.github.yineeng.airlock.core.approval;

import io.github.yineeng.airlock.core.canonical.Sha256;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A person's decision on one held call, written by {@code airlock approve} or
 * {@code airlock reject} as {@code decisions/<ref>.json}. airlock only reads these files; it never
 * writes them, so the folder can be made read-only to airlock (see {@link ApprovalDesk}).
 *
 * @param ref the held call's reference
 * @param sha256 the fingerprint of the call the person read: an approval counts only for a call
 *     with exactly this fingerprint
 * @param verdict approve or reject
 * @param decidedAt when the person decided
 * @param decidedBy who decided, as their operating system user name; a label for the record, not
 *     a proof of identity
 */
public record ApprovalDecision(String ref, String sha256, Verdict verdict, Instant decidedAt, String decidedBy) {

    static final int VERSION = 1;

    private static final Set<String> KEYS = Set.of("version", "ref", "sha256", "verdict", "decided_at", "decided_by");
    private static final Pattern VERDICT = Pattern.compile("approve|reject");
    /** Printable text without line breaks, so it shows as written wherever it is displayed. */
    private static final Pattern NAME = Pattern.compile("[^\\p{Cntrl}]{1,128}");

    /** What the person decided. */
    public enum Verdict {
        APPROVE, REJECT;

        String text() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    public ApprovalDecision {
        Objects.requireNonNull(ref, "ref");
        Objects.requireNonNull(sha256, "sha256");
        Objects.requireNonNull(verdict, "verdict");
        Objects.requireNonNull(decidedAt, "decidedAt");
        Objects.requireNonNull(decidedBy, "decidedBy");
    }

    /**
     * A decision on the held call. The fingerprint is computed again from the call the person read,
     * not copied from the file's {@code sha256} field.
     */
    public static ApprovalDecision on(HeldCall held, Verdict verdict, String decidedBy, Instant now) {
        return new ApprovalDecision(held.ref(), Sha256.hex(held.call()), verdict, now, decidedBy);
    }

    /** The file's contents. */
    public String toJson() {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("version", VERSION);
        fields.put("ref", ref);
        fields.put("sha256", sha256);
        fields.put("verdict", verdict.text());
        fields.put("decided_at", decidedAt.toString());
        fields.put("decided_by", decidedBy);
        return ApprovalJson.write(fields);
    }

    /**
     * Reads a decision file.
     *
     * @param source where the text came from, for error messages
     * @throws ApprovalFileException listing every problem found
     */
    public static ApprovalDecision parse(String json, String source) {
        ApprovalJson.Fields fields = ApprovalJson.read(json, source, "decision", KEYS);
        fields.version(VERSION);
        String ref = fields.text("ref", ApprovalJson.REF, "12 lowercase hex digits");
        String sha256 = fields.text("sha256", ApprovalJson.SHA256, "64 lowercase hex digits");
        String verdict = fields.text("verdict", VERDICT, "approve or reject");
        Instant decidedAt = fields.instant("decided_at");
        String decidedBy = fields.text("decided_by", NAME, "1 to 128 printable characters");
        fields.check();
        return new ApprovalDecision(ref, sha256, Verdict.valueOf(verdict.toUpperCase(java.util.Locale.ROOT)),
                decidedAt, decidedBy);
    }
}
