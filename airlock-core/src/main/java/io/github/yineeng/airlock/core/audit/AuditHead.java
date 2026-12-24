package io.github.yineeng.airlock.core.audit;

/**
 * A record of an audit log named by its seq and hash, as airlock prints it: {@code 1532:9f2c...}.
 * Saved somewhere the log's writers cannot reach, it lets {@code verify} show whether the log was
 * rewritten up to that record, or cut short before it.
 *
 * @param seq the record's seq
 * @param sha256 the record's hash: the SHA-256 of its line
 */
public record AuditHead(long seq, String sha256) {

    public AuditHead {
        AuditChecks.count(seq, 1, "seq");
        sha256 = AuditChecks.sha256(sha256, "sha256");
    }

    /**
     * Reads a head written as {@code <seq>:<sha256>}.
     *
     * @throws IllegalArgumentException if it is not one
     */
    public static AuditHead parse(String text) {
        int colon = text.indexOf(':');
        if (colon < 1 || !text.substring(0, colon).chars().allMatch(c -> c >= '0' && c <= '9')
                || colon > 16) {
            throw new IllegalArgumentException("a head is written <seq>:<sha256>, such as 1532:" + "9f2c".repeat(16));
        }
        return new AuditHead(Long.parseLong(text.substring(0, colon)), text.substring(colon + 1));
    }

    @Override
    public String toString() {
        return seq + ":" + sha256;
    }
}
