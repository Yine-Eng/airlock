package io.github.yineeng.airlock.core.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/**
 * Checks a whole audit log the simple way, for tests of the writer: written separately from the
 * writer's code, so a mistake there is not repeated here. The real verifier comes later.
 *
 * <p>The file must end with a line break. Every line must be a record, except a line that the
 * record right after it seals as torn. Seqs count up from 1, and each {@code prev} is the SHA-256 of
 * the previous line's bytes as stored.
 */
final class ChainCheck {

    private ChainCheck() {
    }

    /** Asserts the log is one intact chain and returns its records in order. */
    static List<AuditRecord> intact(Path file) throws IOException {
        byte[] bytes = Files.readAllBytes(file);
        assertThat(bytes).as("the log ends with a line break").isNotEmpty();
        assertThat(bytes[bytes.length - 1]).as("the log ends with a line break").isEqualTo((byte) '\n');

        List<byte[]> lines = new ArrayList<>();
        List<Long> offsets = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < bytes.length; i++) {
            if (bytes[i] == '\n') {
                lines.add(Arrays.copyOfRange(bytes, start, i));
                offsets.add((long) start);
                start = i + 1;
            }
        }

        List<AuditRecord> records = new ArrayList<>();
        String prev = AuditRecord.GENESIS;
        for (int i = 0; i < lines.size(); i++) {
            byte[] line = lines.get(i);
            if (sealedByNext(lines, offsets, i)) {
                // A half-written line: not a record, and not part of the chain. The torn record after
                // it continues from the line before it, and names its bytes.
                continue;
            }
            AuditRecord record = AuditRecord.parse(line);
            assertThat(record.seq()).as("seq of line %d", i + 1).isEqualTo(records.size() + 1);
            assertThat(record.prev()).as("prev of line %d", i + 1).isEqualTo(prev);
            records.add(record);
            prev = sha256(line);
        }
        return records;
    }

    private static boolean sealedByNext(List<byte[]> lines, List<Long> offsets, int i) {
        if (i + 1 >= lines.size()) {
            return false;
        }
        AuditRecord next;
        try {
            next = AuditRecord.parse(lines.get(i + 1));
        } catch (AuditFormatException e) {
            return false;
        }
        if (next.event() instanceof Torn torn && torn.offset() == offsets.get(i)) {
            byte[] line = lines.get(i);
            assertThat(torn.length()).as("torn length").isEqualTo(line.length);
            assertThat(torn.sha256()).as("torn sha256").isEqualTo(sha256(line));
            return true;
        }
        return false;
    }

    static String sha256(byte[] bytes) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
