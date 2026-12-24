package io.github.yineeng.airlock.core.audit;

import io.github.yineeng.airlock.core.audit.AuditEvent.CallDecision;
import io.github.yineeng.airlock.core.audit.AuditEvent.CallResult;
import io.github.yineeng.airlock.core.audit.AuditEvent.Start;
import io.github.yineeng.airlock.core.audit.AuditEvent.Stop;
import io.github.yineeng.airlock.core.audit.AuditEvent.Torn;
import io.github.yineeng.airlock.core.audit.AuditReport.Outcome;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Checks a whole audit log, from its first byte to its end as it was when the check began.
 *
 * <p>This walks the file on its own, sharing no code with the writer ({@link AuditLog},
 * {@link LogTail}) apart from the record format, so that one mistake cannot hide in both. It checks:
 * <ul>
 *   <li><b>The chain</b>, on the bytes as stored: seqs count up from 1 with no gap, and each
 *       {@code prev} is the SHA-256 of the line before it in the chain.
 *   <li><b>Every line</b>: each is a record exactly as airlock writes it, except a line that the
 *       record right after it seals as torn. A sealed line is checked only by its bytes, never
 *       read as a record: the torn record must give its offset, length and SHA-256 exactly.
 *   <li><b>Results</b>: each result names an earlier decision of the same ref, tool and airlock
 *       instance whose call was forwarded, and each decision has at most one result.
 * </ul>
 *
 * <p>A record of an unknown format version stops the check, but only after the chain around it is
 * checked on its bytes: its own {@code prev}, and the next line's. Damage is reported as damage;
 * only an intact chain around the record makes the outcome {@link Outcome#UNSUPPORTED}.
 *
 * <p>A forwarded call with no result, and an airlock with no stop record, are notes, never damage:
 * the call may still be running in a live log, or airlock may have been killed.
 *
 * <p>The check reads a snapshot: it takes the lock shared just long enough to read the file's
 * length, so no record is half-written at that moment, and checks up to that length. Records added
 * meanwhile are not looked at. A line is never read into memory past {@link AuditRecord#MAX_LINE_BYTES};
 * a longer one is only hashed as it streams past.
 */
public final class AuditVerifier {

    private static final int CHUNK = 64 * 1024;

    /** How every torn record ends: its type and version are the last keys in RFC 8785 order. */
    private static final byte[] TORN_ENDING = ",\"type\":\"torn\",\"version\":1}".getBytes(StandardCharsets.UTF_8);

    private static final JsonMapper LENIENT = JsonMapper.builder().build();

    private AuditVerifier() {
    }

    /**
     * Checks the log in the given audit folder.
     *
     * @param expected a head saved earlier, which the log must still contain with the same hash; or null
     * @throws NoSuchFileException if there is no log
     * @throws IOException if it cannot be read, or stayed locked by a writer for the whole time
     */
    public static AuditReport verify(Path folder, AuditHead expected, Duration lockTimeout) throws IOException {
        Path file = folder.resolve(AuditLog.FILE_NAME);
        long size = snapshotSize(folder, file, lockTimeout);
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            return new Walk(new Lines(channel, size), expected).run();
        }
    }

    /** The log's length at a moment when no writer holds the lock, so no record is half-written. */
    private static long snapshotSize(Path folder, Path file, Duration lockTimeout) throws IOException {
        AuditLock.Held lock;
        try {
            lock = AuditLock.acquireShared(folder.resolve(AuditLog.LOCK_NAME), lockTimeout);
        } catch (NoSuchFileException e) {
            // No writer has ever taken the lock here: a writer creates the lock file before the log.
            return Files.size(file);
        }
        if (lock == null) {
            throw new IOException("the audit log stayed busy for " + lockTimeout.toMillis() + " ms, so it could"
                    + " not be read as it stood at one moment");
        }
        try (lock) {
            return Files.size(file);
        }
    }

    public static AuditReport verify(Path folder, AuditHead expected) throws IOException {
        return verify(folder, expected, AuditLog.LOCK_TIMEOUT);
    }

    /** A line of the file: where it starts, its length and hash, and its bytes if it is short enough to read. */
    private record Line(long number, long offset, long length, String sha256, byte[] bytes) {
        String where() {
            return "line " + number + " (byte " + offset + ")";
        }
    }

    /** Reads the file a line at a time, up to the snapshot's length, holding at most one line's bytes. */
    private static final class Lines {
        private final FileChannel channel;
        private final long size;
        private final ByteBuffer buffer = ByteBuffer.allocate(CHUNK).limit(0);
        private long position;
        private long number;
        /** Bytes after the last line break, if the snapshot ends mid-line. */
        Line unfinished;
        /** The file got shorter than the snapshot while it was read. */
        boolean shrank;

        Lines(FileChannel channel, long size) {
            this.channel = channel;
            this.size = size;
        }

        Line next() throws IOException {
            long offset = position;
            MessageDigest digest = sha256();
            ByteArrayOutputStream kept = new ByteArrayOutputStream();
            while (true) {
                if (!buffer.hasRemaining() && (position >= size || !fill())) {
                    if (position > offset) {
                        unfinished = new Line(++number, offset, position - offset,
                                HexFormat.of().formatHex(digest.digest()), null);
                    }
                    return null;
                }
                int start = buffer.position();
                int end = buffer.limit();
                int at = start;
                while (at < end && buffer.get(at) != '\n') {
                    at++;
                }
                digest.update(buffer.array(), start, at - start);
                if (kept != null) {
                    kept.write(buffer.array(), start, at - start);
                    if (kept.size() > AuditRecord.MAX_LINE_BYTES) {
                        // Too long to be a record: from here on it is only hashed.
                        kept = null;
                    }
                }
                position += at - start;
                buffer.position(at);
                if (at < end) {
                    buffer.get();
                    position++;
                    return new Line(++number, offset, position - 1 - offset, HexFormat.of().formatHex(digest.digest()),
                            kept == null ? null : kept.toByteArray());
                }
            }
        }

        private boolean fill() throws IOException {
            buffer.clear().limit((int) Math.min(CHUNK, size - position));
            int read = channel.read(buffer, position);
            if (read <= 0) {
                shrank = true;
                buffer.limit(0);
                return false;
            }
            buffer.flip();
            return true;
        }
    }

    /** A forwarded call that has no result yet. */
    private record Call(long seq, String ref, String tool, String instance) {
    }

    /** One pass over the lines. */
    private static final class Walk {
        private final Lines lines;
        private final AuditHead expected;

        private long nextSeq = 1;
        private String lastHash = AuditRecord.GENESIS;
        private long records;
        private long starts;
        private long stops;
        private long sealed;
        private AuditHead head;
        private boolean expectedSeen;
        private Outcome outcome;
        private String problem;

        private final BitSet decisions = new BitSet();
        private final BitSet resulted = new BitSet();
        private final Map<Long, Call> waiting = new LinkedHashMap<>();
        private final Map<String, Long> running = new LinkedHashMap<>();
        private final Set<String> stopped = new HashSet<>();

        Walk(Lines lines, AuditHead expected) {
            this.lines = lines;
            this.expected = expected;
        }

        AuditReport run() throws IOException {
            Line current = lines.next();
            while (current != null && outcome == null) {
                Line next = lines.next();
                AuditRecord seal = next == null ? null : sealing(current, next);
                if (seal != null) {
                    checkSealed(current, next, (Torn) seal.event());
                    if (outcome == null) {
                        accept(next, seal);
                    }
                    current = lines.next();
                } else {
                    record(current, next);
                    current = next;
                }
            }
            if (outcome == null && lines.shrank) {
                fail("the log got shorter while it was checked: it was cut");
            }
            if (outcome == null && expected != null && !expectedSeen) {
                fail("the log ends at record " + (nextSeq - 1) + ", before the expected head " + expected.seq()
                        + ": records were cut from the end");
            }
            if (outcome == null && lines.unfinished != null) {
                outcome = Outcome.UNFINISHED;
                problem = "the last line, " + lines.unfinished.where() + ", has no line break and no torn record"
                        + " seals it (" + lines.unfinished.length() + " bytes): a writer may have stopped"
                        + " mid-write, which is not proof of tampering";
            }
            return new AuditReport(outcome == null ? Outcome.INTACT : outcome, problem, records, starts, stops,
                    sealed, head, notes());
        }

        /** The torn record on {@code next}, if it seals {@code line}. Looks at {@code line} by its bytes only. */
        private static AuditRecord sealing(Line line, Line next) {
            if (next.bytes() == null || !endsWith(next.bytes(), TORN_ENDING)) {
                return null;
            }
            try {
                AuditRecord record = AuditRecord.parse(next.bytes());
                return record.event() instanceof Torn torn && torn.offset() == line.offset() ? record : null;
            } catch (AuditFormatException e) {
                return null;
            }
        }

        private void checkSealed(Line line, Line sealLine, Torn torn) {
            if (torn.length() != line.length()) {
                fail(sealLine.where() + " seals " + torn.length() + " bytes at byte " + torn.offset()
                        + ", but the line there has " + line.length());
            } else if (!torn.sha256().equals(line.sha256())) {
                fail(sealLine.where() + " seals the line at byte " + torn.offset()
                        + ", but that line's bytes have changed since");
            } else {
                sealed++;
            }
        }

        /** A line that must be a record of the chain. */
        private void record(Line line, Line next) {
            if (line.bytes() == null) {
                fail(line.where() + " is longer than " + AuditRecord.MAX_LINE_BYTES
                        + " bytes and no torn record seals it");
                return;
            }
            AuditRecord record;
            try {
                record = AuditRecord.parse(line.bytes());
            } catch (AuditFormatException e) {
                if (e.unsupportedVersion()) {
                    unsupported(line, next, e.getMessage());
                } else {
                    fail(line.where() + " is not a record as airlock writes it: " + e.getMessage());
                }
                return;
            }
            if (record.event() instanceof Torn torn) {
                fail(line.where() + " is a torn record for byte " + torn.offset()
                        + ", but no unsealed line starts there just before it");
                return;
            }
            accept(line, record);
        }

        /** Adds a record to the chain, checking its place and what it says. */
        private void accept(Line line, AuditRecord record) {
            if (record.seq() != nextSeq) {
                fail(line.where() + " has seq " + record.seq() + " where " + nextSeq + " was expected: a record"
                        + " was removed, added or moved");
                return;
            }
            if (!record.prev().equals(lastHash)) {
                fail(line.where() + ", record " + record.seq() + ": prev does not match the hash of the record"
                        + " before it: a record was changed, removed, added or moved");
                return;
            }
            switch (record.event()) {
                case Start start -> {
                    starts++;
                    running.put(record.instance(), record.seq());
                }
                case Stop stop -> {
                    stops++;
                    running.remove(record.instance());
                    stopped.add(record.instance());
                }
                case CallDecision decision -> {
                    decisions.set(index(record.seq()));
                    if (decision.forwarded()) {
                        waiting.put(record.seq(), new Call(record.seq(), decision.ref(), decision.tool(),
                                record.instance()));
                    }
                }
                case CallResult result -> checkResult(line, record, result);
                case Torn torn -> {
                    // Counted by checkSealed.
                }
            }
            if (outcome != null) {
                return;
            }
            records++;
            nextSeq++;
            lastHash = line.sha256();
            head = new AuditHead(record.seq(), line.sha256());
            if (expected != null && expected.seq() == record.seq()) {
                expectedSeen = true;
                if (!expected.sha256().equals(line.sha256())) {
                    fail("record " + record.seq() + " has hash " + line.sha256() + ", not the expected head's "
                            + expected.sha256() + ": the log was rewritten up to there");
                }
            }
        }

        private void checkResult(Line line, AuditRecord record, CallResult result) {
            long d = result.decisionSeq();
            String what = line.where() + ", the result in record " + record.seq() + ", ";
            Call call = waiting.get(d);
            if (call == null) {
                if (resulted.get(index(d))) {
                    fail(what + "is a second result for the call decided in record " + d);
                } else if (decisions.get(index(d))) {
                    fail(what + "names record " + d + ", a decision whose call was not forwarded");
                } else {
                    fail(what + "names record " + d + ", which is not a decision");
                }
                return;
            }
            if (!call.ref().equals(result.ref()) || !call.tool().equals(result.tool())
                    || !call.instance().equals(record.instance())) {
                fail(what + "does not match the call decided in record " + d + " (ref, tool or airlock instance"
                        + " differ)");
                return;
            }
            waiting.remove(d);
            resulted.set(index(d));
        }

        private void unsupported(Line line, Line next, String message) {
            Optional<String> ownPrev = prev(line.bytes());
            if (ownPrev.isPresent() && !ownPrev.get().equals(lastHash)) {
                fail(line.where() + " (" + message + "): its prev does not match the hash of the record before it");
                return;
            }
            if (next != null && next.bytes() != null) {
                Optional<String> nextPrev = prev(next.bytes());
                if (nextPrev.isPresent() && !nextPrev.get().equals(line.sha256())) {
                    fail(next.where() + ": prev does not match the hash of " + line.where());
                    return;
                }
            }
            outcome = Outcome.UNSUPPORTED;
            problem = line.where() + ": " + message + "; it and everything after it are unchecked";
        }

        private List<String> notes() {
            List<String> notes = new ArrayList<>();
            for (Call call : waiting.values()) {
                notes.add(stopped.contains(call.instance())
                        ? "the call decided in record " + call.seq() + " (ref " + call.ref() + ", tool " + call.tool()
                                + ") was forwarded but has no result record"
                        : "the call decided in record " + call.seq() + " (ref " + call.ref() + ", tool " + call.tool()
                                + ") has no result yet: it may still be running, or airlock " + call.instance()
                                + " stopped without a stop record");
            }
            running.forEach((instance, seq) -> notes.add("airlock " + instance + " started in record " + seq
                    + " and has no stop record: it is still running, or it was killed or crashed"));
            return notes;
        }

        private void fail(String what) {
            outcome = Outcome.DAMAGED;
            problem = what;
        }

        private static int index(long seq) {
            // Over two thousand million records would be a log of hundreds of gigabytes.
            return Math.toIntExact(seq);
        }
    }

    /** A line's {@code prev}, read leniently, for a record of a format this airlock cannot fully read. */
    private static Optional<String> prev(byte[] line) {
        try {
            JsonNode node = LENIENT.readTree(line);
            JsonNode prev = node == null ? null : node.get("prev");
            return prev != null && prev.isString() ? Optional.of(prev.asString()) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    private static boolean endsWith(byte[] bytes, byte[] ending) {
        if (bytes.length < ending.length) {
            return false;
        }
        for (int i = 0; i < ending.length; i++) {
            if (bytes[bytes.length - ending.length + i] != ending[i]) {
                return false;
            }
        }
        return true;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every Java runtime provides SHA-256", e);
        }
    }
}
